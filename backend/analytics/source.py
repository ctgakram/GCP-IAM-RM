"""Event/history analytics backing the API: BigQuery in the lab, demo data offline."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Protocol

from analytics.metrics import detection_quality, summarize


class AnalyticsSource(Protocol):
    def recent_events(self, limit: int, include_synthetic: bool) -> list[dict]: ...

    def risk_trend(self, days: int, include_synthetic: bool) -> list[dict]: ...

    def latency(self, days: int) -> dict: ...

    def accuracy(self, days: int, since: str | None = None) -> dict: ...


def _latency_from_rows(rows: list[dict]) -> dict:
    by_source: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        src = r["source"]
        if r.get("ingestion_ms") is not None:
            by_source[src]["ingestion"].append(r["ingestion_ms"])
        if r.get("end_to_end_ms") is not None:
            by_source[src]["end_to_end"].append(r["end_to_end_ms"])
        if r.get("alert_ms") is not None:
            by_source[src]["event_to_alert"].append(r["alert_ms"])
    return {
        src: {metric: summarize(values) for metric, values in metrics.items()}
        for src, metrics in by_source.items()
    }


def _trend_from_rows(rows: list[dict], days: int, now: datetime) -> list[dict]:
    """rows: {'day', 'severity', 'n', 'avg_context', 'avg_baseline'} -> one dict per day."""
    out = {}
    for i in range(days - 1, -1, -1):
        day = (now - timedelta(days=i)).date()
        out[day] = {
            "date": day.isoformat(),
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "avg_context": None,
            "avg_baseline": None,
        }
    for r in rows:
        if r["day"] in out:
            out[r["day"]][r["severity"]] = r["n"]
            if r.get("avg_context") is not None:
                out[r["day"]]["avg_context"] = r["avg_context"]
                out[r["day"]]["avg_baseline"] = r["avg_baseline"]
    return list(out.values())


class BigQueryAnalytics:
    def __init__(self, project_id: str, dataset: str) -> None:
        from google.cloud import bigquery

        self._bq = bigquery
        self._client = bigquery.Client(project=project_id)
        self._ds = f"`{project_id}.{dataset}`"  # identifiers come from trusted settings

    def _query(self, sql: str, **params) -> list[dict]:
        bq = self._bq
        types = {int: "INT64", bool: "BOOL", str: "STRING"}
        config = bq.QueryJobConfig(
            query_parameters=[
                bq.ScalarQueryParameter(k, types[type(v)], v) for k, v in params.items()
            ]
        )
        return [dict(r) for r in self._client.query(sql, job_config=config).result()]

    def recent_events(self, limit, include_synthetic):
        sql = f"""
            SELECT event_id, source, event_time, receive_time, processed_at, service_name,
                   method_name, principal_email, resource_name, change_type, matched_rules
            FROM {self._ds}.events
            WHERE event_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 30 DAY)
              AND (@syn OR source != 'SYNTHETIC')
            ORDER BY event_time DESC LIMIT @n"""  # noqa: S608 - dataset from settings
        return self._query(sql, n=limit, syn=include_synthetic)

    def risk_trend(self, days, include_synthetic):
        sql = f"""
            WITH h AS (
              SELECT DATE(recorded_at) AS day, severity, COUNT(DISTINCT finding_id) AS n
              FROM {self._ds}.findings_history
              WHERE recorded_at >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @d DAY)
                AND status IN ('OPEN', 'REOPENED') AND (@syn OR NOT synthetic)
              GROUP BY day, severity),
            r AS (
              SELECT DATE(scored_at) AS day,
                     ROUND(AVG(IF(scoring_model = 'context_aware', risk_score, NULL)), 1)
                       AS avg_context,
                     ROUND(AVG(IF(scoring_model = 'baseline', risk_score, NULL)), 1) AS avg_baseline
              FROM {self._ds}.risk_history
              WHERE scored_at >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @d DAY)
                AND (@syn OR NOT synthetic)
              GROUP BY day)
            SELECT h.day, h.severity, h.n, r.avg_context, r.avg_baseline
            FROM h LEFT JOIN r USING (day)"""  # noqa: S608
        return _trend_from_rows(
            self._query(sql, d=days, syn=include_synthetic), days, datetime.now(UTC)
        )

    def latency(self, days):
        sql = f"""
            SELECT source,
                   TIMESTAMP_DIFF(receive_time, event_time, MILLISECOND) AS ingestion_ms,
                   TIMESTAMP_DIFF(processed_at, event_time, MILLISECOND) AS end_to_end_ms
            FROM {self._ds}.events
            WHERE event_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @d DAY)
              AND processed_at IS NOT NULL"""  # noqa: S608
        alerts = f"""
            SELECT IF(synthetic, 'ALERTS_SYNTHETIC', 'ALERTS') AS source,
                   TIMESTAMP_DIFF(sent_at, event_time, MILLISECOND) AS alert_ms
            FROM {self._ds}.alert_history
            WHERE created_at >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @d DAY)
              AND status IN ('SENT', 'LOGGED') AND sent_at IS NOT NULL
              AND event_time IS NOT NULL"""  # noqa: S608
        return _latency_from_rows(self._query(sql, d=days) + self._query(alerts, d=days))

    def accuracy(self, days, since=None):
        # `since` excludes events processed before the rules being evaluated were deployed.
        sql = f"""
            SELECT raw_event_reference, matched_rules FROM {self._ds}.events
            WHERE source = 'SYNTHETIC'
              AND event_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @d DAY)
              AND processed_at >= TIMESTAMP(@since)"""  # noqa: S608
        return detection_quality(self._query(sql, d=days, since=since or "1970-01-01T00:00:00Z"))


class DemoAnalytics:
    """Offline analytics over the demo dataset (local development, no GCP)."""

    def __init__(
        self,
        events: list[dict],
        history: list[dict],
        risk: list[dict],
        alerts: list[dict] | None = None,
    ) -> None:
        self._events = events
        self._history = history
        self._risk = risk
        self._alerts = alerts or []

    def recent_events(self, limit, include_synthetic):
        rows = [e for e in self._events if include_synthetic or e["source"] != "SYNTHETIC"]
        return sorted(rows, key=lambda e: e["event_time"], reverse=True)[:limit]

    def risk_trend(self, days, include_synthetic):
        counts: dict = defaultdict(lambda: defaultdict(set))
        for h in self._history:
            if h["status"] in ("OPEN", "REOPENED") and (include_synthetic or not h["synthetic"]):
                day = datetime.fromisoformat(h["recorded_at"]).date()
                counts[day][h["severity"]].add(h["finding_id"])
        scores: dict = defaultdict(lambda: defaultdict(list))
        for r in self._risk:
            scores[datetime.fromisoformat(r["scored_at"]).date()][r["scoring_model"]].append(
                r["risk_score"]
            )
        rows = []
        for day, sev in counts.items():
            ctx, base = scores[day]["context_aware"], scores[day]["baseline"]
            for s, ids in sev.items():
                rows.append(
                    {
                        "day": day,
                        "severity": s,
                        "n": len(ids),
                        "avg_context": round(sum(ctx) / len(ctx), 1) if ctx else None,
                        "avg_baseline": round(sum(base) / len(base), 1) if base else None,
                    }
                )
        return _trend_from_rows(rows, days, datetime.now(UTC))

    def latency(self, days):
        rows = []
        for e in self._events:
            start = datetime.fromisoformat(e["event_time"])
            rows.append(
                {
                    "source": e["source"],
                    "ingestion_ms": (
                        datetime.fromisoformat(e["receive_time"]) - start
                    ).total_seconds()
                    * 1000,
                    "end_to_end_ms": (
                        datetime.fromisoformat(e["processed_at"]) - start
                    ).total_seconds()
                    * 1000,
                }
            )
        for a in self._alerts:
            if a.get("sent_at") and a.get("event_time"):
                delta = datetime.fromisoformat(a["sent_at"]) - datetime.fromisoformat(
                    a["event_time"]
                )
                source = "ALERTS_SYNTHETIC" if a.get("synthetic") else "ALERTS"
                rows.append({"source": source, "alert_ms": delta.total_seconds() * 1000})
        return _latency_from_rows(rows)

    def accuracy(self, days, since=None):
        rows = [e for e in self._events if not since or e["processed_at"] >= since]
        return detection_quality(rows)
