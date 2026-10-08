"""Destinations for processed events (the historical event store, brief sections 9 and 20)."""

import logging

from analyzer.processor import ProcessedEvent

logger = logging.getLogger(__name__)


def event_row(result: ProcessedEvent) -> dict:
    """Row for the BigQuery `events` table (schema: terraform/modules/bigquery/schemas)."""
    event = result.event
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
        "processed_at": result.processed_at.isoformat(),
        "matched_rules": sorted({m.rule_id for m in result.matches}),
    }


class BigQueryEventSink:
    """Streaming insert into BigQuery. ``row_ids`` gives best-effort dedup at BigQuery
    level as well; the Firestore claim is the authoritative idempotency check."""

    def __init__(self, project_id: str, dataset: str, table: str = "events") -> None:
        from google.cloud import bigquery  # lazy: only needed when BigQuery is used

        self._client = bigquery.Client(project=project_id)
        self._table = f"{project_id}.{dataset}.{table}"

    def write(self, result: ProcessedEvent) -> None:
        errors = self._client.insert_rows_json(
            self._table, [event_row(result)], row_ids=[result.event.event_id]
        )
        if errors:
            raise RuntimeError(f"BigQuery insert failed: {errors}")


class RuleMatchLogSink:
    """One structured log line per rule match (findings are persisted from Phase 6)."""

    def write(self, result: ProcessedEvent) -> None:
        for m in result.matches:
            logger.info(
                "rule matched",
                extra={
                    "event_id": result.event.event_id,
                    "rule_id": m.rule_id,
                    "severity": m.severity.value if m.severity else None,
                    "resource": m.resource,
                    "principal": m.principal,
                    "match_key": m.match_key,
                    "source": result.event.source.value,
                    "environment": result.context.environment if result.context else None,
                    "sensitivity": result.context.sensitivity if result.context else None,
                },
            )


class InMemoryEventSink:
    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.results: list[ProcessedEvent] = []

    def write(self, result: ProcessedEvent) -> None:
        self.rows.append(event_row(result))
        self.results.append(result)


class LogOnlyEventSink:
    """Local development without BigQuery."""

    def write(self, result: ProcessedEvent) -> None:
        logger.info("event not stored (log-only mode)", extra={"event_id": result.event.event_id})
