"""Phase 12 analysis: join experiment runs with the platform's own server-side records.

Inputs (experiments/results/<dir>/):
  runs.jsonl            Experiments 1-5 (scripts/experiment_detection.py)
  scan_requests.csv     Cloud Run request log of the scheduled POST /scan (timestamp,status,latency)
  ../<rem-dir>/*.json   Experiment 7 runs (scripts/experiment_remediation.py --out-dir <rem-dir>)
  logs_counts.json      optional: analyzer/ingestion log message counts for the window

BigQuery (dataset security_monitor), keyed by the event IDs recorded in each run:
  events.event_time / receive_time / processed_at
  findings_history.recorded_at  (when the finding transition was written)
  alert_history                 (sent / suppressed alerts of the experiment findings)

Outputs (same directory): latency_runs.csv, latency_summary.csv, scores.csv, alerts.csv,
remediation_runs.csv, remediation_summary.csv, h1_baseline.csv, summary.json

Usage:
  python scripts/analyze_phase12.py --project mcs-capstone-511004 \
      --dir 2026-11-28-phase12-experiments --rem-dir 2026-11-28-phase12-remediation
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from datetime import datetime
from pathlib import Path

from google.cloud import bigquery

RESULTS = Path(__file__).resolve().parent.parent / "experiments" / "results"
DATASET = "security_monitor"


def stats(values: list[float]) -> dict:
    v = sorted(x for x in values if x is not None)
    if not v:
        return {"n": 0}
    p95 = v[min(len(v) - 1, round(0.95 * (len(v) - 1)))]  # nearest-rank on n-1, as export_latency
    return {"n": len(v), "min": round(v[0], 2), "median": round(statistics.median(v), 2),
            "mean": round(statistics.mean(v), 2), "p95": round(p95, 2), "max": round(v[-1], 2),
            "stdev": round(statistics.stdev(v), 2) if len(v) > 1 else 0.0}


def ts(x) -> datetime | None:
    return datetime.fromisoformat(x) if isinstance(x, str) else x


def secs(a, b):
    a, b = ts(a), ts(b)
    return round((b - a).total_seconds(), 3) if a and b else None


def write_csv(path: Path, rows: list[dict]):
    if not rows:
        return
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    print("wrote", path)


def flatten_runs(runs: list[dict]) -> list[dict]:
    """One row per (experiment, run, phase) with the IDs needed for the BigQuery join."""
    out = []
    for r in runs:
        if not r.get("ok"):
            continue
        parts = [(r["experiment"], r)] if r["experiment"] != "exp5" else \
            [(f"exp5-{env}", r[env]) for env in ("development", "production")]
        for name, x in parts:
            for phase in ("detected", "resolved"):
                d = x.get(phase)
                if d:
                    out.append({"experiment": name, "run": r["run"], "phase": phase,
                                "rule_id": x.get("rule_id", r.get("rule_id")),
                                "finding_id": d["finding_id"], "event_id": d["event_id"],
                                "status": d["status"], "risk_score": d["risk_score"],
                                "baseline_score": d["baseline_score"],
                                "severity": d["severity"], "environment": d.get("environment"),
                                "sensitivity": d.get("sensitivity")})
    return out


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--project", required=True)
    p.add_argument("--dir", required=True)
    p.add_argument("--rem-dir")
    args = p.parse_args()
    d = RESULTS / args.dir
    bq = bigquery.Client(project=args.project)
    table = f"`{args.project}.{DATASET}"

    runs = [json.loads(line) for line in (d / "runs.jsonl").read_text("utf-8").splitlines() if line]
    rows = flatten_runs(runs)
    event_ids = sorted({r["event_id"] for r in rows})
    finding_ids = sorted({r["finding_id"] for r in rows})
    cfg = bigquery.QueryJobConfig(query_parameters=[
        bigquery.ArrayQueryParameter("ids", "STRING", event_ids),
        bigquery.ArrayQueryParameter("fids", "STRING", finding_ids)])

    ev = {x["event_id"]: x for x in bq.query(
        f"SELECT event_id, MIN(event_time) event_time, MIN(receive_time) receive_time, "
        f"MIN(processed_at) processed_at, COUNT(*) bq_rows FROM {table}.events` "
        f"WHERE event_id IN UNNEST(@ids) GROUP BY event_id", job_config=cfg).result()}
    fh = {(x["finding_id"], x["event_id"]): x["recorded_at"] for x in bq.query(
        f"SELECT finding_id, event_id, MIN(recorded_at) recorded_at FROM {table}.findings_history` "
        f"WHERE event_id IN UNNEST(@ids) GROUP BY finding_id, event_id", job_config=cfg).result()}

    for r in rows:
        e = ev.get(r["event_id"], {})
        r["event_time"] = e.get("event_time")
        r["ingestion_s"] = secs(e.get("event_time"), e.get("receive_time"))
        r["analyzer_done_s"] = secs(e.get("event_time"), e.get("processed_at"))
        r["finding_recorded_s"] = secs(e.get("event_time"), fh.get((r["finding_id"], r["event_id"])))
        r["pipeline_s"] = secs(e.get("receive_time"), e.get("processed_at"))
    write_csv(d / "latency_runs.csv", rows)

    summary_rows, summary = [], {}
    for exp in dict.fromkeys(r["experiment"] for r in rows):
        for phase in ("detected", "resolved"):
            sel = [r for r in rows if r["experiment"] == exp and r["phase"] == phase]
            for metric in ("ingestion_s", "pipeline_s", "finding_recorded_s"):
                s = stats([r[metric] for r in sel])
                summary_rows.append({"experiment": exp, "phase": phase, "metric": metric, **s})
                summary[f"{exp}/{phase}/{metric}"] = s
    allreal = [r["finding_recorded_s"] for r in rows if r["phase"] == "detected"]
    summary["all/detected/finding_recorded_s"] = stats(allreal)
    summary_rows.append({"experiment": "all", "phase": "detected", "metric": "finding_recorded_s",
                         **stats(allreal)})
    write_csv(d / "latency_summary.csv", summary_rows)

    # scores per experiment (context-aware vs baseline, observed on real resources)
    score_rows = [{k: r[k] for k in ("experiment", "run", "rule_id", "risk_score", "baseline_score",
                                     "severity", "environment", "sensitivity")}
                  for r in rows if r["phase"] == "detected"]
    write_csv(d / "scores.csv", score_rows)

    # alerts of the experiment findings
    alerts = [dict(x) for x in bq.query(
        f"SELECT finding_id, event_id, rule_id, channel, status, reason, event_time, created_at, "
        f"sent_at, risk_score FROM {table}.alert_history` WHERE finding_id IN UNNEST(@fids) "
        f"AND event_id IN UNNEST(@ids) ORDER BY created_at", job_config=cfg).result()]
    for a in alerts:
        a["alert_latency_s"] = secs(a["event_time"], a["sent_at"])
    write_csv(d / "alerts.csv", alerts)
    summary["alerts"] = {
        "total": len(alerts),
        "by_status": {s: sum(1 for a in alerts if a["status"] == s) for s in {a["status"] for a in alerts}},
        "sent_latency_s": stats([a["alert_latency_s"] for a in alerts if a["status"] == "SENT"]),
    }

    # reliability: BigQuery rows per event (duplicates would show as >1) + optional log counts
    summary["reliability"] = {
        "experiment_events": len(event_ids),
        "events_found_in_bigquery": len(ev),
        "events_with_more_than_one_row": sum(1 for x in ev.values() if x["bq_rows"] > 1),
        "runs_ok": sum(1 for r in runs if r.get("ok")),
        "runs_failed": sum(1 for r in runs if not r.get("ok")),
    }
    lc = d / "logs_counts.json"
    if lc.exists():
        summary["reliability"]["log_counts"] = json.loads(lc.read_text("utf-8"))

    # H1: periodic-inspection baseline from the observed scheduled scans
    scans = []
    with (d / "scan_requests.csv").open(encoding="utf-8") as f:
        for t, status, lat in csv.reader(f):
            if status == "200" and lat.endswith("s"):
                scans.append(float(lat[:-1]))
    s = stats(scans)
    interval = 3600.0
    h1 = {"scan_duration_s": s, "interval_s": interval,
          # a change at a uniformly random time waits U(0, interval) for the next scan,
          # then the scan runs: expected = interval/2 + mean scan; p95 = 0.95*interval + p95 scan
          "periodic_expected_s": round(interval / 2 + s["mean"], 1),
          "periodic_p95_s": round(0.95 * interval + s["p95"], 1),
          "event_driven_detect_median_s": summary["all/detected/finding_recorded_s"].get("median"),
          "event_driven_detect_p95_s": summary["all/detected/finding_recorded_s"].get("p95")}
    summary["h1"] = h1
    write_csv(d / "h1_baseline.csv", [{"model": "periodic (hourly scan, observed duration)",
                                       "expected_s": h1["periodic_expected_s"],
                                       "p95_s": h1["periodic_p95_s"]},
                                      {"model": "event-driven (observed)",
                                       "expected_s": h1["event_driven_detect_median_s"],
                                       "p95_s": h1["event_driven_detect_p95_s"]}])

    # Experiment 7 runs
    if args.rem_dir:
        rem = []
        for fp in sorted((RESULTS / args.rem_dir).glob("execute-*.json")):
            x = json.loads(fp.read_text("utf-8"))
            rem.append({"file": fp.name, "status": x.get("status"), "passed": x.get("passed"),
                        **{k: v for k, v in x.get("latency_seconds", {}).items()},
                        "human_approval_s": secs(x["timestamps"].get("dry_run_at"),
                                                 x["timestamps"].get("approved_at"))
                        if x.get("timestamps") else None})
        write_csv(d / "remediation_runs.csv", rem)
        keys = [k for k in (rem[0] if rem else {}) if k not in ("file", "status", "passed")]
        rs = [{"step": k, **stats([r[k] for r in rem if isinstance(r.get(k), (int, float))])}
              for k in keys]
        write_csv(d / "remediation_summary.csv", rs)
        summary["remediation"] = {"runs": len(rem),
                                  "verified": sum(1 for r in rem if r["status"] == "VERIFIED"),
                                  "steps": {r["step"]: {k: v for k, v in r.items() if k != "step"}
                                            for r in rs}}

    (d / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k.startswith("all") or k in
                      ("alerts", "reliability", "h1")}, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
