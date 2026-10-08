"""Export observed pipeline latencies from Cloud Run logs to CSV.

Handles both services' structured logs:
  ingestion  "event published": ingestion_latency_ms (audit-log timestamp -> ingestion)
  analyzer   "event processed": also pubsub_latency_ms (Pub/Sub publish -> analyzer) and
                                end_to_end_latency_ms (event_time -> processed by analyzer)

Usage:
  gcloud logging read 'resource.type=cloud_run_revision AND
      resource.labels.service_name:secmon-' --project <project-id> --freshness=1h
      --limit=5000 --format=json > logs.json
  python scripts/export_latency.py logs.json out.csv [--source AUDIT_LOG] [--since 2026-...Z]
"""

import argparse
import csv
import json
import statistics

FIELDS = [
    "logged_at_utc",
    "service",
    "event_id",
    "source",
    "method_name",
    "ingestion_latency_ms",
    "pubsub_latency_ms",
    "end_to_end_latency_ms",
]
MESSAGES = {"event published": "ingestion", "event processed": "analyzer"}


def summarize(name: str, values: list[float]) -> str:
    if not values:
        return f"{name}: n=0"
    values = sorted(values)
    p95 = values[min(len(values) - 1, round(0.95 * (len(values) - 1)))]
    return (
        f"{name}: n={len(values)} min={values[0]} median={statistics.median(values)} "
        f"mean={statistics.mean(values):.1f} p95={p95} max={values[-1]}"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("logs")
    parser.add_argument("out")
    parser.add_argument("--source", help="keep only this event source (e.g. AUDIT_LOG)")
    parser.add_argument("--since", help="keep entries at/after this RFC 3339 UTC timestamp")
    args = parser.parse_args()

    entries = json.load(open(args.logs, encoding="utf-8-sig"))
    rows = []
    for entry in sorted(entries, key=lambda e: e["timestamp"]):
        if args.since and entry["timestamp"] < args.since:
            continue
        payload = entry.get("jsonPayload") or {}
        service = MESSAGES.get(payload.get("message"))
        if not service:
            continue
        if args.source and payload.get("source") not in (args.source, None):
            continue
        row = {"logged_at_utc": entry["timestamp"], "service": service}
        row.update({f: payload.get(f) for f in FIELDS[2:]})
        rows.append(row)

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"wrote {len(rows)} rows to {args.out}")
    for field in FIELDS[5:]:
        print(summarize(field, [r[field] for r in rows if isinstance(r[field], int | float)]))


if __name__ == "__main__":
    main()
