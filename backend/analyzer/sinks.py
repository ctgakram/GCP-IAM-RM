"""Destinations for processed events (the historical event store, brief sections 9 and 20)."""

import json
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
        assessments = {id(s.match): s for s in result.scored}
        for m in result.matches:
            scored = assessments.get(id(m))
            a = scored.assessment if scored else None
            logger.info(
                "rule matched",
                extra={
                    "event_id": result.event.event_id,
                    "rule_id": m.rule_id,
                    "risk_severity": a.severity.value if a else None,
                    "rule_severity": m.severity.value if m.severity else None,
                    "risk_score": a.risk_score if a else None,
                    "baseline_score": a.baseline_score if a else None,
                    "baseline_severity": a.baseline_severity.value if a else None,
                    "finding_id": scored.finding_id if scored else None,
                    "resource": m.resource,
                    "principal": m.principal,
                    "match_key": m.match_key,
                    "source": result.event.source.value,
                    "environment": result.context.environment if result.context else None,
                    "sensitivity": result.context.sensitivity if result.context else None,
                },
            )


def risk_rows(result: ProcessedEvent) -> list[dict]:
    """Two rows per scored match (baseline and context-aware) for BigQuery `risk_history`."""
    rows = []
    synthetic = result.event.source.value == "SYNTHETIC"
    for s in result.scored:
        a = s.assessment
        common = {
            "finding_id": s.finding_id,
            "rule_id": s.match.rule_id,
            "model_version": a.model_version,
            "synthetic": synthetic,
            "scored_at": result.processed_at.isoformat(),
        }
        rows.append(
            {
                **common,
                "scoring_model": "baseline",
                "risk_score": a.baseline_score,
                "severity": a.baseline_severity.value,
            }
        )
        rows.append(
            {
                **common,
                "scoring_model": "context_aware",
                "risk_score": a.risk_score,
                "severity": a.severity.value,
                **{name: c.value for name, c in a.components.items()},
                # JSON columns take a JSON-encoded string in streaming inserts
                "weights": json.dumps({name: c.weight for name, c in a.components.items()}),
            }
        )
    return rows


class BigQueryRiskSink:
    def __init__(self, project_id: str, dataset: str, table: str = "risk_history") -> None:
        from google.cloud import bigquery

        self._client = bigquery.Client(project=project_id)
        self._table = f"{project_id}.{dataset}.{table}"

    def write(self, result: ProcessedEvent) -> None:
        rows = risk_rows(result)
        if not rows:
            return
        row_ids = [f"{result.event.event_id}|{r['finding_id']}|{r['scoring_model']}" for r in rows]
        errors = self._client.insert_rows_json(self._table, rows, row_ids=row_ids)
        if errors:
            raise RuntimeError(f"BigQuery risk_history insert failed: {errors}")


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
