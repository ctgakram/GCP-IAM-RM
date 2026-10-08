"""Export observed ingestion latency from the ingestion service's Cloud Run logs to CSV.

Usage:
  gcloud logging read 'resource.type="cloud_run_revision" AND
      resource.labels.service_name="secmon-ingestion" AND jsonPayload.logger="ingestion"'
      --project <project-id> --freshness=1h --limit=1000 --format=json > logs.json
  python scripts/export_ingestion_latency.py logs.json out.csv
"""

import csv
import json
import statistics
import sys


def main(logs_path: str, out_path: str) -> None:
    entries = json.load(open(logs_path, encoding="utf-8-sig"))
    rows = []
    for entry in sorted(entries, key=lambda e: e["timestamp"]):
        payload = entry.get("jsonPayload", {})
        if payload.get("message") != "event published":
            continue
        rows.append(
            {
                "logged_at_utc": entry["timestamp"],
                "event_id": payload.get("event_id"),
                "service_name": payload.get("service_name"),
                "method_name": payload.get("method_name"),
                "ingestion_latency_ms": payload.get("ingestion_latency_ms"),
            }
        )
    if not rows:
        sys.exit("no 'event published' entries found")

    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    latencies = [r["ingestion_latency_ms"] for r in rows]
    print(
        f"n={len(latencies)} min={min(latencies)} median={statistics.median(latencies)} "
        f"mean={statistics.mean(latencies):.1f} max={max(latencies)}"
    )


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
