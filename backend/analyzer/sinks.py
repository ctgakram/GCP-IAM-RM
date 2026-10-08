"""Destinations for processed events (the historical event store, brief sections 9 and 20)."""

import logging
from datetime import datetime
from typing import Protocol

from models.events import NormalizedSecurityEvent

logger = logging.getLogger(__name__)


class EventSink(Protocol):
    def write(self, event: NormalizedSecurityEvent, processed_at: datetime) -> None: ...


def event_row(event: NormalizedSecurityEvent, processed_at: datetime) -> dict:
    """Row for the BigQuery `events` table (schema: terraform/modules/bigquery/schemas)."""
    return {
        "event_id": event.event_id,
        "source": event.source.value,
        "event_time": event.event_time.isoformat(),
        "receive_time": event.receive_time.isoformat(),
        "service_name": event.service_name,
        "method_name": event.method_name,
        "principal_email": event.principal_email,
        "principal_type": event.principal_type.value,
        "project_id": event.project_id,
        "resource_name": event.resource_name,
        "resource_type": event.resource_type,
        "change_type": event.change_type.value,
        "raw_event_reference": event.raw_event_reference,
        "processed_at": processed_at.isoformat(),
    }


class BigQueryEventSink:
    """Streaming insert into BigQuery. ``row_ids`` gives best-effort dedup at BigQuery
    level as well; the Firestore claim is the authoritative idempotency check."""

    def __init__(self, project_id: str, dataset: str, table: str = "events") -> None:
        from google.cloud import bigquery  # lazy: only needed when BigQuery is used

        self._client = bigquery.Client(project=project_id)
        self._table = f"{project_id}.{dataset}.{table}"

    def write(self, event: NormalizedSecurityEvent, processed_at: datetime) -> None:
        errors = self._client.insert_rows_json(
            self._table, [event_row(event, processed_at)], row_ids=[event.event_id]
        )
        if errors:
            raise RuntimeError(f"BigQuery insert failed: {errors}")


class InMemoryEventSink:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def write(self, event: NormalizedSecurityEvent, processed_at: datetime) -> None:
        self.rows.append(event_row(event, processed_at))


class LogOnlyEventSink:
    """Local development without BigQuery."""

    def write(self, event: NormalizedSecurityEvent, processed_at: datetime) -> None:
        logger.info("event not stored (log-only mode)", extra={"event_id": event.event_id})
