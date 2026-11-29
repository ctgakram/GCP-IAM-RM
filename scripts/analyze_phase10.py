"""Phase 10: summarise the local and lab benchmark results into tables for the report.

Inputs (written by benchmark_local.py / benchmark_lab.py):
  <dir>/local/local_summary.csv, <dir>/local/local_meta.json
  <dir>/lab/lab_runs.jsonl, <dir>/lab/lab_latency_<run>.csv

Outputs in <dir>:
  local_by_size.csv   median (min-max) over the repeats, per batch size
  lab_by_run.csv      one row per lab batch, incl. Cloud Monitoring figures
  phase10_summary.json

Usage:
  python scripts/analyze_phase10.py --dir experiments/results/2026-11-29-phase10-benchmark
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from benchmark_lab import monitoring


def read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def local(d: Path) -> list[dict]:
    rows = read_csv(d / "local" / "local_summary.csv")
    out = []
    for size in sorted({int(r["size"]) for r in rows}):
        rs = [r for r in rows if int(r["size"]) == size]

        def col(k, rs=rs):
            return [float(r[k]) for r in rs]

        out.append({
            "size": size, "repeats": len(rs),
            "messages": int(rs[0]["messages"]),
            "errors_total": int(sum(col("errors"))),
            "duplicates_acked": f"{int(sum(col('duplicates_acknowledged')))}/"
                                f"{int(sum(col('duplicates_sent')))}",
            "findings": int(rs[0]["findings"]),
            "throughput_ev_s_median": round(statistics.median(col("throughput_events_per_s")), 1),
            "throughput_ev_s_min": min(col("throughput_events_per_s")),
            "throughput_ev_s_max": max(col("throughput_events_per_s")),
            "latency_ms_p50_median": round(statistics.median(col("latency_ms_p50")), 2),
            "latency_ms_p95_median": round(statistics.median(col("latency_ms_p95")), 2),
            "latency_ms_p99_median": round(statistics.median(col("latency_ms_p99")), 2),
            "cpu_ms_per_event_median": round(statistics.median(
                [float(r["cpu_s"]) * 1000 / int(r["messages"]) for r in rs]), 2),
        })
    return out


def bigquery_stats(run_id: str, cutoff: datetime | None = None) -> dict:
    """Recompute completion and latency from BigQuery after the run.

    During the run, BigQuery streaming rows can become visible to queries only minutes later
    (observed: 114 of 1,000 rows not visible after 20 min although all were processed within
    19 s), so the run-time numbers can be incomplete. event_time is the publish time set by
    the harness (laptop clock, offset ~0.55 s from time.google.com), processed_at the
    analyzer's clock.

    `cutoff`: rows processed at or after it came from a manual dead-letter replay; they count
    as recovered but are excluded from latency and throughput (lab/replay.json).
    """
    from google.cloud import bigquery

    q = """
    SELECT COUNT(*) AS n, COUNT(DISTINCT event_id) AS d, MIN(event_time) AS first_pub,
      MIN(processed_at) AS first_proc, MAX(processed_at) AS last_proc,
      ARRAY_AGG(TIMESTAMP_DIFF(processed_at, event_time, MICROSECOND) / 1e6) AS lat
    FROM `mcs-capstone-511004.security_monitor.events`
    WHERE event_id LIKE @p AND processed_at < @cutoff"""
    client = bigquery.Client(project="mcs-capstone-511004")
    cutoff = cutoff or datetime(2100, 1, 1, tzinfo=UTC)
    cfg = bigquery.QueryJobConfig(query_parameters=[
        bigquery.ScalarQueryParameter("p", "STRING", f"syn-bench-{run_id}-%"),
        bigquery.ScalarQueryParameter("cutoff", "TIMESTAMP", cutoff)])
    r = next(iter(client.query(q, job_config=cfg).result()))
    total = next(iter(client.query(
        "SELECT COUNT(DISTINCT event_id) AS d, COUNT(*) AS n "
        "FROM `mcs-capstone-511004.security_monitor.events` WHERE event_id LIKE @p",
        job_config=bigquery.QueryJobConfig(query_parameters=cfg.query_parameters[:1])).result()))
    lat = sorted(r.lat or [])

    def pct(p):
        return round(lat[max(0, min(len(lat) - 1, -(-len(lat) * p // 100) - 1))], 3)

    drain = (r.last_proc - r.first_pub).total_seconds()
    return {"bq_rows": total.n, "processed_distinct": total.d, "processed_in_run": r.d,
            "recovered_by_replay": total.d - r.d, "drain_s": round(drain, 3),
            "last_proc": r.last_proc.isoformat(),
            "server_span_s": round((r.last_proc - r.first_proc).total_seconds(), 3),
            "throughput_events_per_s": round(r.d / drain, 2),  # events processed in the run
            "latency_s_p50": pct(50), "latency_s_p95": pct(95), "latency_s_p99": pct(99),
            "latency_s_max": round(lat[-1], 3), "latency_s_mean": round(statistics.fmean(lat), 3)}


def request_log_codes(start: datetime, end: datetime) -> dict[str, int]:
    """Push requests to the analyzer by HTTP status, from Cloud Run request logs.

    Authoritative for error rates: Cloud Monitoring's request_count undercounted (repeat batch:
    576 vs 1,050 HTTP 200 in the request logs). /scan and /alerts calls are excluded.
    """
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/logging.read"])
    session = AuthorizedSession(creds)
    flt = ('resource.type="cloud_run_revision" AND resource.labels.service_name="secmon-analyzer" '
           'AND log_id("run.googleapis.com/requests") AND httpRequest.requestMethod="POST" '
           'AND NOT httpRequest.requestUrl:"/scan" AND NOT httpRequest.requestUrl:"/alerts" '
           f'AND timestamp>="{start.isoformat()}" AND timestamp<="{end.isoformat()}"')
    counts: dict[str, int] = {}
    token = None
    while True:
        body = {"resourceNames": ["projects/mcs-capstone-511004"], "filter": flt,
                "pageSize": 1000, **({"pageToken": token} if token else {})}
        resp = session.post("https://logging.googleapis.com/v2/entries:list", json=body, timeout=60)
        resp.raise_for_status()
        j = resp.json()
        for e in j.get("entries", []):
            code = str(e.get("httpRequest", {}).get("status"))
            counts[code] = counts.get(code, 0) + 1
        token = j.get("nextPageToken")
        if not token:
            return counts


def lab(d: Path) -> list[dict]:
    runs = [json.loads(x) for x in (d / "lab" / "lab_runs.jsonl").read_text("utf-8").splitlines()
            if x.strip()]
    replay_file = d / "lab" / "replay.json"
    replay = json.loads(replay_file.read_text("utf-8")) if replay_file.exists() else {}
    out = []
    for r in runs:
        cutoff = (datetime.fromisoformat(replay["original_processing_cutoff"])
                  if replay.get("run_id") == r["run_id"] else None)
        r = {**r, "run_time_visible": r["processed_distinct"],
             **bigquery_stats(r["run_id"], cutoff)}
        # Monitoring points arrive minutes late; re-read the same window now (see D82)
        start, end = (datetime.fromisoformat(t) for t in r["monitoring"]["window"])
        end = max(end, datetime.fromisoformat(r["last_proc"]) + timedelta(minutes=2))
        m = monitoring(start, end)
        codes = request_log_codes(start, datetime.fromisoformat(r["last_proc"]) + timedelta(minutes=3))
        out.append({
            "run_id": r["run_id"], "workload": r["workload"], "size": r["size"],
            "messages": r["messages"], "publish_errors": r["publish_errors"],
            "processed_in_run": r["processed_in_run"],
            "recovered_by_replay": r["recovered_by_replay"],
            "processed": r["processed_distinct"], "bq_rows": r["bq_rows"],
            "visible_in_bq_at_run_end": r["run_time_visible"],
            "exactly_once": r["bq_rows"] == r["processed_distinct"] == r["size"],
            "publish_s": r["publish_s"], "drain_s": r["drain_s"],
            "server_span_s": r["server_span_s"],
            "throughput_ev_s": r["throughput_events_per_s"],
            "latency_s_p50": r["latency_s_p50"], "latency_s_p95": r["latency_s_p95"],
            "latency_s_p99": r["latency_s_p99"], "latency_s_max": r["latency_s_max"],
            "requests": sum(codes.values()),
            "http_2xx": sum(v for k, v in codes.items() if k.startswith("2")),
            "http_409": codes.get("409", 0),
            "http_429": codes.get("429", 0),
            "http_5xx": sum(v for k, v in codes.items() if k.startswith("5")),
            "http_other": sum(v for k, v in codes.items()
                              if not k.startswith(("2", "5")) and k not in ("409", "429")),
            "error_rate_5xx": round(sum(v for k, v in codes.items() if k.startswith("5"))
                                    / max(1, sum(codes.values())), 4),
            "dead_lettered": m["dead_lettered"],
            "instances_max": m["instances_max"],
            "cpu_util_p99_max": m["cpu_utilization_p99_max"],
            "mem_util_p99_max": m["memory_utilization_p99_max"],
            "billable_instance_s": m["billable_instance_time_s"],
            "backlog_max": m["backlog_max"],
            "oldest_unacked_s_max": m["oldest_unacked_s_max"],
            "server_latency_ms_p50_peak_min": m["request_latency_ms_p50_max_minute"],
            "server_latency_ms_p95_peak_min": m["request_latency_ms_p95_max_minute"],
            "firestore_writes": m["firestore_writes"],
            "firestore_reads": m["firestore_reads"],
            "firestore_writes_per_event": round(m["firestore_writes"] / r["size"], 2),
        })
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--dir", required=True)
    d = Path(p.parse_args().dir)
    loc, lb = local(d), lab(d)
    write_csv(d / "local_by_size.csv", loc)
    write_csv(d / "lab_by_run.csv", lb)
    meta = json.loads((d / "local" / "local_meta.json").read_text("utf-8"))
    summary = {
        "local": {"status": meta["status"], "cpu_mode": meta["cpu_mode"],
                  "processor": meta["processor"], "python": meta["python"], "by_size": loc},
        "lab": {"status": "OBSERVED (deployed analyzer, Pub/Sub push, Firestore, BigQuery)",
                "runs": lb},
    }
    (d / "phase10_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
