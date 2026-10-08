"""Ingestion service (Cloud Run, Eventarc target).

Receives Eventarc Cloud Audit Logs CloudEvents, validates and normalizes them,
stamps ``receive_time`` and publishes to Pub/Sub. It does no risk analysis, so it
returns quickly.

Response contract with Eventarc (Pub/Sub push semantics: any 2xx acks the message,
anything else is retried):

* published -> 200
* invalid or deliberately ignored -> 200 (acked; logged), so a bad message cannot
  cause an endless retry loop
* publishing failed -> 503, so Eventarc redelivers later
"""

import json
import logging
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from common.app import create_service_app
from common.config import get_settings
from ingestion.parser import IgnoredEvent, InvalidEvent, parse_audit_log_event
from ingestion.publisher import EventPublisher, build_publisher

logger = logging.getLogger("ingestion")

MAX_BODY_BYTES = 2_000_000

app = create_service_app(
    service="ingestion",
    title="Security Monitor - Ingestion",
    description="Receives Eventarc CloudEvents, normalizes them and publishes to Pub/Sub.",
)


class IngestResponse(BaseModel):
    status: Literal["published", "ignored", "rejected"]
    event_id: str | None = None
    message_id: str | None = None
    reason: str | None = None


@lru_cache
def get_publisher() -> EventPublisher:
    return build_publisher(get_settings())


@app.post("/", response_model=IngestResponse, tags=["events"])
async def receive_event(
    request: Request, publisher: Annotated[EventPublisher, Depends(get_publisher)]
) -> IngestResponse:
    receive_time = datetime.now(UTC)
    delivery_id = request.headers.get("ce-id")

    raw = await request.body()
    if len(raw) > MAX_BODY_BYTES:
        return _rejected("body too large", delivery_id)
    try:
        body = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _rejected("body is not valid JSON", delivery_id)

    try:
        event = parse_audit_log_event(request.headers, body, receive_time)
    except IgnoredEvent as exc:
        logger.info("event ignored", extra={"delivery_id": delivery_id, "reason": str(exc)})
        return IngestResponse(status="ignored", reason=str(exc))
    except InvalidEvent as exc:
        return _rejected(str(exc), delivery_id)

    try:
        message_id = await run_in_threadpool(publisher.publish, event)
    except Exception:
        logger.exception(
            "publish failed; returning 503 for redelivery",
            extra={"event_id": event.event_id, "delivery_id": delivery_id},
        )
        raise HTTPException(status_code=503, detail="event could not be published") from None

    logger.info(
        "event published",
        extra={
            "event_id": event.event_id,
            "delivery_id": delivery_id,
            "message_id": message_id,
            "service_name": event.service_name,
            "method_name": event.method_name,
            "resource_name": event.resource_name,
            "ingestion_latency_ms": round(event.ingestion_latency_ms, 1),
        },
    )
    return IngestResponse(status="published", event_id=event.event_id, message_id=message_id)


def _rejected(reason: str, delivery_id: str | None) -> IngestResponse:
    logger.warning("event rejected", extra={"delivery_id": delivery_id, "reason": reason})
    return IngestResponse(status="rejected", reason=reason)
