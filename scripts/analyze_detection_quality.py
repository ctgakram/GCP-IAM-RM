"""Detection quality on the real lab events of Phase 12 (precision / recall / F1 per rule).

Ground truth comes from the experiment design (what each change is, by rule definition in
docs/security-rules.md), not from the analyzer:

  exp1  roles/owner -> service account            : IAM-001
  exp2  roles/editor -> service account           : IAM-002
  exp3  allUsers on an unlabelled bucket          : STORAGE-001
  exp4  user-managed service-account key created  : SA-002
  exp5  allUsers on a bucket labelled sensitivity=high (development / production):
        STORAGE-001 and STORAGE-002
  every revert (binding removed)                  : no rule (true negative)

Observed: `matched_rules` of each recorded event in BigQuery `security_monitor.events`
(event IDs from latency_runs.csv). Status: OBSERVED (lab events), labels by design.

Output: <out>/lab_detection_events.csv, lab_detection_by_rule.csv, lab_detection_summary.json

Usage:
  python scripts/analyze_detection_quality.py \
      --runs experiments/results/2026-11-28-phase12-experiments/latency_runs.csv \
      --out experiments/results/2026-11-29-phase13-detection-quality
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

EXPECTED = {
    "exp1": {"IAM-001"},
    "exp2": {"IAM-002"},
    "exp3": {"STORAGE-001"},
    "exp4": {"SA-002"},
    "exp5-development": {"STORAGE-001", "STORAGE-002"},
    "exp5-production": {"STORAGE-001", "STORAGE-002"},
}


def matched_rules(project: str, dataset: str, event_ids: list[str]) -> dict[str, list[str]]:
    from google.cloud import bigquery

    client = bigquery.Client(project=project)
    q = (f"SELECT event_id, matched_rules FROM `{project}.{dataset}.events` "
         "WHERE event_id IN UNNEST(@ids)")
    cfg = bigquery.QueryJobConfig(
        query_parameters=[bigquery.ArrayQueryParameter("ids", "STRING", event_ids)])
    return {r.event_id: sorted(r.matched_rules or []) for r in client.query(q, cfg).result()}


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--runs", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--project", default="mcs-capstone-511004")
    p.add_argument("--dataset", default="security_monitor")
    a = p.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    with open(a.runs, encoding="utf-8", newline="") as f:
        runs = list(csv.DictReader(f))
    observed = matched_rules(a.project, a.dataset, sorted({r["event_id"] for r in runs}))

    events, tp, fp, fn = [], Counter(), Counter(), Counter()
    tn = 0
    for r in runs:
        expected = EXPECTED[r["experiment"]] if r["phase"] == "detected" else set()
        got = set(observed.get(r["event_id"], []))
        if r["event_id"] not in observed:
            raise SystemExit(f"event {r['event_id']} not in BigQuery")
        for rule in got & expected:
            tp[rule] += 1
        for rule in got - expected:
            fp[rule] += 1
        for rule in expected - got:
            fn[rule] += 1
        tn += not expected and not got
        events.append({"experiment": r["experiment"], "run": r["run"], "phase": r["phase"],
                       "event_id": r["event_id"], "expected": ";".join(sorted(expected)),
                       "matched": ";".join(sorted(got)), "correct": got == expected})

    with (out / "lab_detection_events.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(events[0]))
        w.writeheader()
        w.writerows(events)

    by_rule = []
    for rule in sorted(set(tp) | set(fp) | set(fn)):
        t, fpos, fneg = tp[rule], fp[rule], fn[rule]
        prec = t / (t + fpos) if t + fpos else 0.0
        rec = t / (t + fneg) if t + fneg else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        by_rule.append({"rule_id": rule, "tp": t, "fp": fpos, "fn": fneg,
                        "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3)})
    with (out / "lab_detection_by_rule.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(by_rule[0]))
        w.writeheader()
        w.writerows(by_rule)

    summary = {
        "status": "OBSERVED (lab events, Phase 12); ground truth by experiment design",
        "events": len(events),
        "change_events": sum(e["phase"] == "detected" for e in events),
        "revert_events": sum(e["phase"] != "detected" for e in events),
        "events_fully_correct": sum(e["correct"] for e in events),
        "tp": sum(tp.values()), "fp": sum(fp.values()), "fn": sum(fn.values()),
        "true_negative_events": tn,
        "not_covered": "SA-002 key deletion (no revert event recorded); IAM-003/004/005, SA-001 "
                       "and NET-001 not exercised with real events in Phase 12",
    }
    (out / "lab_detection_summary.json").write_text(json.dumps(summary, indent=2), "utf-8")
    print(json.dumps(summary, indent=2))
    for r in by_rule:
        print(r)


if __name__ == "__main__":
    main()
