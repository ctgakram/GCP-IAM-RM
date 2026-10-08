"""Detection quality of labelled synthetic scenarios (brief section 34).

Reads the analyzer's results for SYNTHETIC events from BigQuery (`events.matched_rules`),
compares them with the ground truth in backend/synthetic/scenarios.py (EXPECTED_RULES)
and reports TP/FP/FN per rule plus precision, recall and F1. Optionally writes CSVs.

Usage (repository root, backend virtualenv, Application Default Credentials):
  python scripts/evaluate_detection.py --project <id> --since 2026-10-08T10:20:00Z \
      [--out experiments/results/<run>/]
"""

import argparse
import csv
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from synthetic.scenarios import EXPECTED_RULES  # noqa: E402

_PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_DATASET_ID = re.compile(r"^[A-Za-z0-9_]{1,1024}$")


def fetch(project: str, dataset: str, since: str) -> list[dict]:
    from google.cloud import bigquery

    # Table names cannot be query parameters, so the identifiers are validated strictly.
    if not (_PROJECT_ID.match(project) and _DATASET_ID.match(dataset)):
        raise SystemExit("invalid --project or --dataset")
    client = bigquery.Client(project=project)
    table = f"`{project}.{dataset}.events`"  # identifiers validated above
    columns = "event_id, raw_event_reference, matched_rules, event_time, processed_at"
    where = "source = 'SYNTHETIC' AND processed_at >= @since ORDER BY processed_at"
    # Only validated identifiers are interpolated; the timestamp value is a query parameter.
    query = f"SELECT {columns} FROM {table} WHERE {where}"  # noqa: S608
    job = client.query(query, job_config=bigquery.QueryJobConfig(
        query_parameters=[bigquery.ScalarQueryParameter("since", "TIMESTAMP", since)]))
    return [dict(row) for row in job.result()]


def evaluate(rows: list[dict]) -> tuple[list[dict], Counter, Counter, Counter]:
    per_event, tp, fp, fn = [], Counter(), Counter(), Counter()
    for row in rows:
        scenario = (row["raw_event_reference"] or "").split(":")[1]
        expected = EXPECTED_RULES.get(scenario)
        if expected is None:
            continue
        actual = set(row["matched_rules"] or [])
        for rule in actual & expected:
            tp[rule] += 1
        for rule in actual - expected:
            fp[rule] += 1
        for rule in expected - actual:
            fn[rule] += 1
        per_event.append({
            "event_id": row["event_id"],
            "scenario": scenario,
            "expected": " ".join(sorted(expected)),
            "actual": " ".join(sorted(actual)),
            "correct": actual == expected,
        })
    return per_event, tp, fp, fn


def ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    parser.add_argument("--dataset", default="security_monitor")
    parser.add_argument("--since", required=True, help="RFC 3339 UTC timestamp")
    parser.add_argument("--out", help="directory for detection_events.csv / detection_by_rule.csv")
    args = parser.parse_args()

    per_event, tp, fp, fn = evaluate(fetch(args.project, args.dataset, args.since))
    rules = sorted(set(tp) | set(fp) | set(fn) | set().union(*EXPECTED_RULES.values()))
    by_rule = []
    for rule in rules:
        p, r = ratio(tp[rule], tp[rule] + fp[rule]), ratio(tp[rule], tp[rule] + fn[rule])
        f1 = round(2 * p * r / (p + r), 4) if p and r else None
        by_rule.append({"rule_id": rule, "tp": tp[rule], "fp": fp[rule], "fn": fn[rule],
                        "precision": p, "recall": r, "f1": f1})

    print(f"events evaluated: {len(per_event)}  "
          f"fully correct: {sum(e['correct'] for e in per_event)}")
    for e in per_event:
        mark = "OK " if e["correct"] else "BAD"
        print(f"  {mark} {e['scenario']:<28} expected [{e['expected']}] actual [{e['actual']}]")
    T, F, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    print(f"overall: TP={T} FP={F} FN={N} precision={ratio(T, T + F)} recall={ratio(T, T + N)}")

    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        for name, rows in (("detection_events.csv", per_event), ("detection_by_rule.csv", by_rule)):
            with (out / name).open("w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
        print(f"wrote CSVs to {out}")


if __name__ == "__main__":
    main()
