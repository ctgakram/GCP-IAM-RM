"""Phase 10: throughput benchmark of the deployed pipeline in the lab project (brief section 36).

Publishes synthetic batches to the `security-events` topic, so they take the deployed path
    Pub/Sub -> push subscription -> analyzer (Cloud Run) -> Firestore + BigQuery
(the audit-log -> Eventarc -> ingestion leg is not part of this test; Phase 12 measured it).
Events are `source=SYNTHETIC`: they never alert and are never remediated.

Per batch it records:
  * publish times (laptop clock) and BigQuery `processed_at` (server clock) per event
  * completion: distinct events in BigQuery vs published, rows per event (exactly-once)
  * Cloud Monitoring for the batch window: analyzer request count by response code (error
    rate), server request latency, instance count, CPU / memory utilisation, subscription
    backlog and dead-letter count, Firestore document reads / writes

Commands:
  run      publish batches and collect results
           python scripts/benchmark_lab.py run --out-dir experiments/results/<dir>
               [--sizes 100 500 1000 5000 10000] [--workload unique|repeat]
               [--duplicate-rate 0.05] [--pause 240] [--timeout 1200]
  cleanup  delete the Firestore findings, assets and dedup records the runs created
           python scripts/benchmark_lab.py cleanup --out-dir experiments/results/<dir> [--yes]

BigQuery rows are kept as evidence (marked synthetic, event IDs `syn-bench-*`).

Note: BigQuery streaming rows can become visible to queries minutes after they were written,
so the completion check here can time out although every event was processed. The final
numbers are recomputed from BigQuery afterwards by analyze_phase10.py.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from analyzer.dedup import document_id
from synthetic.scenarios import ScenarioContext
from synthetic.workload import build_batch

PROJECT = "mcs-capstone-511004"
TOPIC = "security-events"
SUBSCRIPTION = "security-events-analyzer"
SERVICE = "secmon-analyzer"
DATASET = f"{PROJECT}.security_monitor"
SIZES = [100, 500, 1000, 5000, 10000]
MONITORING_LAG_S = 180  # Cloud Monitoring points appear a few minutes after the fact


def now() -> datetime:
    return datetime.now(UTC)


def pct(values: list[float], p: float) -> float:
    """Nearest-rank percentile (same definition as analyze_phase12.py)."""
    s = sorted(values)
    return s[max(0, min(len(s) - 1, -(-len(s) * p // 100) - 1))] if s else float("nan")


# ------------------------------------------------------------------ publishing
def publish_batch(batch) -> dict:
    from google.cloud import pubsub_v1

    client = pubsub_v1.PublisherClient()
    topic = client.topic_path(PROJECT, TOPIC)
    futures, sent = [], {}
    first = now()
    for b in batch:
        t = now()
        event = b.event.model_copy(update={"event_time": t, "receive_time": t})
        data = event.model_dump_json().encode()
        attrs = {"event_id": event.event_id, "source": event.source.value,
                 "method_name": event.method_name, "scenario": b.scenario, "benchmark": "phase10"}
        for _ in range(2 if b.duplicate else 1):  # a duplicate is sent right after: near-simultaneous
            futures.append(client.publish(topic, data, **attrs))
        sent[event.event_id] = t
    errors = 0
    for f in futures:
        try:
            f.result(timeout=120)
        except Exception as exc:  # noqa: BLE001 - counted and reported, not hidden
            errors += 1
            print(f"publish failed: {exc}", file=sys.stderr)
    return {"first_publish": first, "last_publish": now(), "messages": len(futures),
            "publish_errors": errors, "sent": sent}


# ------------------------------------------------------------------ BigQuery
def bq():
    from google.cloud import bigquery

    return bigquery.Client(project=PROJECT)


def wait_processed(run_id: str, expected: int, timeout_s: int) -> dict:
    from google.cloud import bigquery

    q = (f"SELECT COUNT(DISTINCT event_id) AS d, COUNT(*) AS n FROM `{DATASET}.events` "
         "WHERE event_id LIKE @p AND DATE(receive_time) >= DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)")
    cfg = bigquery.QueryJobConfig(query_parameters=[
        bigquery.ScalarQueryParameter("p", "STRING", f"syn-bench-{run_id}-%")])
    client, deadline, last = bq(), time.monotonic() + timeout_s, (-1, 0)
    while True:
        r = next(iter(client.query(q, job_config=cfg).result()))
        if (r.d, r.n) != last:
            print(f"  {now():%H:%M:%S} processed {r.d}/{expected} (rows {r.n})", file=sys.stderr)
            last = (r.d, r.n)
        if r.d >= expected or time.monotonic() > deadline:
            return {"distinct": r.d, "rows": r.n, "complete": r.d >= expected,
                    "observed_at": now().isoformat()}
        time.sleep(10)


def fetch_rows(run_id: str) -> list[dict]:
    from google.cloud import bigquery

    q = (f"SELECT event_id, receive_time, processed_at FROM `{DATASET}.events` "
         "WHERE event_id LIKE @p AND DATE(receive_time) >= DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)")
    cfg = bigquery.QueryJobConfig(query_parameters=[
        bigquery.ScalarQueryParameter("p", "STRING", f"syn-bench-{run_id}-%")])
    return [dict(r) for r in bq().query(q, job_config=cfg).result()]


# ------------------------------------------------------------------ Cloud Monitoring (REST)
def monitoring(start: datetime, end: datetime) -> dict:
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/monitoring.read"])
    session = AuthorizedSession(creds)
    url = f"https://monitoring.googleapis.com/v3/projects/{PROJECT}/timeSeries"
    run_res = (f'resource.type="cloud_run_revision" AND '
               f'resource.labels.service_name="{SERVICE}"')
    sub_res = (f'resource.type="pubsub_subscription" AND '
               f'resource.labels.subscription_id="{SUBSCRIPTION}"')

    def series(metric: str, res: str, aligner: str, reducer: str | None = None,
               group: list[str] | None = None) -> list[dict]:
        params = {"filter": f'metric.type="{metric}" AND {res}',
                  "interval.startTime": start.isoformat().replace("+00:00", "Z"),
                  "interval.endTime": end.isoformat().replace("+00:00", "Z"),
                  "aggregation.alignmentPeriod": "60s",
                  "aggregation.perSeriesAligner": aligner}
        if reducer:
            params["aggregation.crossSeriesReducer"] = reducer
            params["aggregation.groupByFields"] = group or []
        r = session.get(url, params=params, timeout=60)
        r.raise_for_status()
        out = []
        for ts in r.json().get("timeSeries", []):
            labels = {**ts.get("metric", {}).get("labels", {})}
            pts = [float(p["value"].get("doubleValue", p["value"].get("int64Value", 0)))
                   for p in ts.get("points", [])]
            out.append({"labels": labels, "points": pts})
        return out

    def total(s):
        return sum(sum(x["points"]) for x in s)

    def peak(s):
        return max((max(x["points"]) for x in s if x["points"]), default=None)

    codes = series("run.googleapis.com/request_count", run_res, "ALIGN_DELTA", "REDUCE_SUM",
                   ["metric.label.response_code"])
    by_code = {x["labels"].get("response_code", "?"): int(sum(x["points"])) for x in codes}
    any_res = "resource.type=\"firestore_instance\""
    return {
        "window": [start.isoformat(), end.isoformat()],
        "requests_by_code": by_code,
        "request_latency_ms_p50_max_minute": peak(series(
            "run.googleapis.com/request_latencies", run_res, "ALIGN_PERCENTILE_50", "REDUCE_MAX")),
        "request_latency_ms_p95_max_minute": peak(series(
            "run.googleapis.com/request_latencies", run_res, "ALIGN_PERCENTILE_95", "REDUCE_MAX")),
        "request_latency_ms_p99_max_minute": peak(series(
            "run.googleapis.com/request_latencies", run_res, "ALIGN_PERCENTILE_99", "REDUCE_MAX")),
        "instances_max": peak(series("run.googleapis.com/container/instance_count", run_res,
                                     "ALIGN_MAX", "REDUCE_SUM")),
        "cpu_utilization_p99_max": peak(series("run.googleapis.com/container/cpu/utilizations",
                                               run_res, "ALIGN_PERCENTILE_99", "REDUCE_MAX")),
        "memory_utilization_p99_max": peak(series(
            "run.googleapis.com/container/memory/utilizations", run_res, "ALIGN_PERCENTILE_99",
            "REDUCE_MAX")),
        "billable_instance_time_s": total(series("run.googleapis.com/container/billable_instance_time",
                                                 run_res, "ALIGN_DELTA", "REDUCE_SUM")),
        "backlog_max": peak(series("pubsub.googleapis.com/subscription/num_undelivered_messages",
                                   sub_res, "ALIGN_MAX", "REDUCE_SUM")),
        "oldest_unacked_s_max": peak(series(
            "pubsub.googleapis.com/subscription/oldest_unacked_message_age", sub_res,
            "ALIGN_MAX", "REDUCE_MAX")),
        "dead_lettered": total(series("pubsub.googleapis.com/subscription/dead_letter_message_count",
                                      sub_res, "ALIGN_DELTA", "REDUCE_SUM")),
        "firestore_writes": total(series("firestore.googleapis.com/document/write_count", any_res,
                                         "ALIGN_DELTA", "REDUCE_SUM")),
        "firestore_reads": total(series("firestore.googleapis.com/document/read_count", any_res,
                                        "ALIGN_DELTA", "REDUCE_SUM")),
        "firestore_deletes": total(series("firestore.googleapis.com/document/delete_count",
                                          any_res, "ALIGN_DELTA", "REDUCE_SUM")),
    }


# ------------------------------------------------------------------ run
def run(a) -> None:
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    runs_file = out / "lab_runs.jsonl"
    stamp = now().strftime("%m%d%H%M")
    for i, size in enumerate(a.sizes):
        if i:
            print(f"pause {a.pause} s", file=sys.stderr)
            time.sleep(a.pause)
        run_id = f"{stamp}{a.workload[0]}{size}"
        batch = build_batch(size, run_id, ScenarioContext(project_id=PROJECT), a.workload,
                            a.duplicate_rate)
        print(f"{now():%H:%M:%S} run {run_id}: publishing {size} events "
              f"({sum(b.duplicate for b in batch)} duplicated)", file=sys.stderr)
        pub = publish_batch(batch)
        done = wait_processed(run_id, size, a.timeout)
        rows = fetch_rows(run_id)
        processed = [r["processed_at"] for r in rows]
        last_processed = max(processed) if processed else now()
        lat = [(r["processed_at"] - pub["sent"][r["event_id"]]).total_seconds() for r in rows
               if r["event_id"] in pub["sent"]]
        wait = MONITORING_LAG_S - (now() - last_processed).total_seconds()
        if wait > 0:
            time.sleep(wait)
        mon = monitoring(pub["first_publish"] - timedelta(minutes=1),
                         last_processed + timedelta(minutes=2))
        span = (last_processed - min(processed)).total_seconds() if processed else None
        drain = (last_processed - pub["first_publish"]).total_seconds()
        codes = mon["requests_by_code"]
        requests = sum(codes.values())
        record = {
            "run_id": run_id, "size": size, "workload": a.workload,
            "duplicate_rate": a.duplicate_rate,
            "duplicates_sent": pub["messages"] - size, "messages": pub["messages"],
            "publish_errors": pub["publish_errors"],
            "first_publish": pub["first_publish"].isoformat(),
            "last_publish": pub["last_publish"].isoformat(),
            "publish_s": round((pub["last_publish"] - pub["first_publish"]).total_seconds(), 3),
            "processed_distinct": done["distinct"], "bq_rows": done["rows"],
            "complete": done["complete"],
            "first_processed": min(processed).isoformat() if processed else None,
            "last_processed": last_processed.isoformat(),
            "drain_s": round(drain, 3),
            "server_span_s": round(span, 3) if span is not None else None,
            "throughput_events_per_s": round(done["distinct"] / drain, 2) if drain > 0 else None,
            "latency_s_min": round(min(lat), 3) if lat else None,
            "latency_s_p50": round(pct(lat, 50), 3) if lat else None,
            "latency_s_mean": round(statistics.fmean(lat), 3) if lat else None,
            "latency_s_p95": round(pct(lat, 95), 3) if lat else None,
            "latency_s_p99": round(pct(lat, 99), 3) if lat else None,
            "latency_s_max": round(max(lat), 3) if lat else None,
            "requests": requests,
            "requests_non_2xx": sum(v for k, v in codes.items() if not k.startswith("2")),
            "monitoring": mon,
        }
        with runs_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")
        with (out / f"lab_latency_{run_id}.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["event_id", "published_at", "processed_at", "latency_s"])
            for r in sorted(rows, key=lambda r: r["event_id"]):
                t = pub["sent"].get(r["event_id"])
                w.writerow([r["event_id"], t.isoformat() if t else "", r["processed_at"].isoformat(),
                            round((r["processed_at"] - t).total_seconds(), 3) if t else ""])
        print(f"  done: {done['distinct']}/{size} in {drain:.1f} s "
              f"({record['throughput_events_per_s']} ev/s), p50 {record['latency_s_p50']} s, "
              f"p95 {record['latency_s_p95']} s, rows {done['rows']}, codes {codes}",
              file=sys.stderr)


# ------------------------------------------------------------------ cleanup
def cleanup(a) -> None:
    from google.cloud import firestore

    out = Path(a.out_dir)
    runs = [json.loads(x) for x in (out / "lab_runs.jsonl").read_text("utf-8").splitlines() if x]
    tags = [f"b{r['run_id']}" for r in runs]
    db = firestore.Client(project=PROJECT)

    def ours(text: str | None) -> bool:
        return bool(text) and any(t in text for t in tags)

    def our_finding(doc: dict) -> bool:
        first_by = (doc.get("status_history") or [{}])[0].get("by", "")
        return (first_by.startswith("syn-bench-") and ours(first_by)) or ours(
            doc.get("resource")) or ours(doc.get("principal"))

    findings = [d.reference for d in db.collection("findings").where("synthetic", "==", True).stream()
                if our_finding(d.to_dict())]
    assets = [d.reference for d in db.collection("assets").stream() if ours(d.to_dict().get("resource"))]
    dedup = [db.collection("processed_events").document(document_id(f"syn-bench-{r['run_id']}-{i:05d}"))
             for r in runs for i in range(r["size"])]
    print(f"to delete: {len(findings)} findings, {len(assets)} assets, "
          f"{len(dedup)} dedup records (missing ones are ignored)")
    if not a.yes:
        print("dry run; pass --yes to delete")
        return
    refs = findings + assets + dedup
    for i in range(0, len(refs), 400):
        b = db.batch()
        for ref in refs[i:i + 400]:
            b.delete(ref)
        b.commit()
    left = sum(1 for d in db.collection("findings").where("synthetic", "==", True).stream()
               if our_finding(d.to_dict()))
    print(f"deleted {len(refs)} documents; benchmark findings left: {left}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out-dir", required=True)
    r.add_argument("--sizes", type=int, nargs="+", default=SIZES)
    r.add_argument("--workload", choices=["unique", "repeat"], default="unique")
    r.add_argument("--duplicate-rate", type=float, default=0.05)
    r.add_argument("--pause", type=int, default=240, help="seconds between batches")
    r.add_argument("--timeout", type=int, default=1200, help="max seconds to wait per batch")
    c = sub.add_parser("cleanup")
    c.add_argument("--out-dir", required=True)
    c.add_argument("--yes", action="store_true")
    a = p.parse_args()
    run(a) if a.cmd == "run" else cleanup(a)


if __name__ == "__main__":
    main()
