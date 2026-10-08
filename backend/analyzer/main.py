"""Analyzer service (Cloud Run, Pub/Sub push subscriber).

Response contract with Pub/Sub (102/200/201/202/204 acknowledge; anything else is
retried with the subscription's backoff, then dead-lettered after
max_delivery_attempts):

* processed or duplicate          -> 200 (ack)
* malformed message               -> 400 (retried, then dead-lettered for inspection)
* same event in progress elsewhere -> 409 (retried later)
* processing error                -> 500 (retried; dead-lettered if it keeps failing)
"""

import logging
import os
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from analyzer.dedup import (
    ClaimResult,
    FirestoreProcessedEventStore,
    InMemoryProcessedEventStore,
)
from analyzer.processor import EventProcessor
from analyzer.push import InvalidPushMessage, decode_event, parse_envelope
from analyzer.sinks import BigQueryEventSink, LogOnlyEventSink, RuleMatchLogSink
from common.app import create_service_app
from common.config import Settings, get_settings
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher, StorageBucketLookup

logger = logging.getLogger("analyzer")

app = create_service_app(
    service="analyzer",
    title="Security Monitor - Analyzer",
    description="Consumes normalized events, runs security rules and calculates risk.",
)


class PushResponse(BaseModel):
    status: Literal["processed", "duplicate"]
    event_id: str
    matched_rules: list[str] = []


def build_processor(settings: Settings) -> EventProcessor:
    if settings.app_env == "lab" or os.environ.get("FIRESTORE_EMULATOR_HOST"):
        store = FirestoreProcessedEventStore(
            settings.gcp_project_id or "local-dev-project",
            settings.firestore_database,
            lease_seconds=settings.dedup_lease_seconds,
            ttl_days=settings.processed_event_ttl_days,
        )
    else:
        store = InMemoryProcessedEventStore(settings.dedup_lease_seconds)

    config = load_platform_config(settings.config_dir)
    lab = settings.app_env == "lab"
    enricher = ContextEnricher(
        AssetClassifier(config.assets),
        StorageBucketLookup(settings.gcp_project_id) if lab else None,
    )
    rules = build_rule_engine(settings, config)

    sinks = [RuleMatchLogSink()]
    if lab:
        sinks.append(BigQueryEventSink(settings.gcp_project_id, settings.bigquery_dataset))
    else:
        sinks.append(LogOnlyEventSink())
    return EventProcessor(store, sinks, enricher=enricher, rules=rules)


@lru_cache
def get_processor() -> EventProcessor:
    return build_processor(get_settings())


@app.post("/", response_model=PushResponse, tags=["events"])
async def receive_push(
    request: Request, processor: Annotated[EventProcessor, Depends(get_processor)]
) -> PushResponse:
    received_at = datetime.now(UTC)
    envelope = None
    try:
        envelope = parse_envelope(await request.json())
        event = decode_event(envelope)
    except (InvalidPushMessage, ValueError) as exc:  # ValueError covers a non-JSON body
        logger.warning(
            "push message rejected",
            extra={
                "reason": str(exc),
                "message_id": envelope.message.message_id if envelope else None,
                "delivery_attempt": envelope.delivery_attempt if envelope else None,
            },
        )
        raise HTTPException(status_code=400, detail="invalid push message") from None

    context = {
        "event_id": event.event_id,
        "message_id": envelope.message.message_id,
        "delivery_attempt": envelope.delivery_attempt,
        "source": event.source.value,
        "method_name": event.method_name,
    }

    try:
        outcome = await run_in_threadpool(processor.process, event)
    except Exception:
        logger.exception("event processing failed", extra=context)
        raise HTTPException(status_code=500, detail="processing failed") from None

    if outcome.status == ClaimResult.IN_PROGRESS:
        logger.info("event in progress elsewhere; asking for redelivery", extra=context)
        raise HTTPException(status_code=409, detail="event is being processed")

    if outcome.status == ClaimResult.DUPLICATE:
        logger.info("duplicate event acknowledged", extra=context)
        return PushResponse(status="duplicate", event_id=event.event_id)

    publish_time = envelope.message.publish_time
    matched = sorted({m.rule_id for m in outcome.result.matches})
    logger.info(
        "event processed",
        extra={
            **context,
            "matched_rules": matched,
            "ingestion_latency_ms": round(event.ingestion_latency_ms, 1),
            "pubsub_latency_ms": _ms(publish_time, received_at),
            "end_to_end_latency_ms": _ms(event.event_time, outcome.processed_at),
        },
    )
    return PushResponse(status="processed", event_id=event.event_id, matched_rules=matched)


def _ms(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return round((end - start).total_seconds() * 1000, 1)
