"""Phase 12, RQ4: operating cost of the lab deployment from a Cloud Billing report export.

Input: the Billing Reports CSV exported by the project owner (console only; no API returns
costs) in experiments/results/billing/. Volumes come from BigQuery.

Labels kept separate in the output:
  observed  - figures read from the billing export or counted in BigQuery
  derived   - ratios computed from observed figures (cost per month / 1,000 events / finding)

Usage:
  python scripts/analyze_cost.py [--billing-dir experiments/results/billing]
      [--start 2026-10-08] [--end 2026-11-29]
"""

from __future__ import annotations

import argparse
import csv
import json
from datetime import date
from pathlib import Path

from google.cloud import bigquery

PROJECT = "mcs-capstone-511004"
DATASET = f"{PROJECT}.security_monitor"
DAYS_PER_MONTH = 30.44


def read_billing(path: Path) -> dict:
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    header, data = rows[0], rows[1:]
    project = next(dict(zip(header, r, strict=False)) for r in data if r and r[1] == PROJECT)
    totals = {r[6]: float(r[7]) for r in data if len(r) > 7 and r[6] and not r[1]}

    def money(key: str) -> float:
        return float(project[key])

    return {
        "file": path.name,
        "usage_cost_usd": money("Usage cost ($)"),
        "negotiated_savings_usd": money("Negotiated savings ($)"),
        "savings_programs_usd": money("Savings programs ($)"),
        "other_savings_usd": money("Other savings ($)"),
        "net_unrounded_usd": money("Unrounded subtotal ($)"),
        "net_subtotal_usd": money("Subtotal ($)"),
        "tax_usd": totals.get("Tax", 0.0),
    }


def volumes(start: date, end: date) -> dict:
    c = bigquery.Client(project=PROJECT)
    q = f"""
    SELECT
     (SELECT COUNT(DISTINCT event_id) FROM `{DATASET}.events`
       WHERE DATE(receive_time) BETWEEN @s AND @e) AS events,
     (SELECT COUNT(*) FROM `{DATASET}.events`
       WHERE DATE(receive_time) BETWEEN @s AND @e) AS event_rows,
     (SELECT COUNT(DISTINCT finding_id) FROM `{DATASET}.findings_history`
       WHERE DATE(recorded_at) BETWEEN @s AND @e) AS findings,
     (SELECT COUNT(DISTINCT IF(NOT IFNULL(synthetic, FALSE), finding_id, NULL))
       FROM `{DATASET}.findings_history` WHERE DATE(recorded_at) BETWEEN @s AND @e) AS real_findings,
     (SELECT COUNT(*) FROM `{DATASET}.alert_history`
       WHERE DATE(created_at) BETWEEN @s AND @e) AS alert_decisions,
     (SELECT COUNT(DISTINCT remediation_id) FROM `{DATASET}.remediation_history`
       WHERE DATE(recorded_at) BETWEEN @s AND @e) AS remediations
    """
    cfg = bigquery.QueryJobConfig(query_parameters=[
        bigquery.ScalarQueryParameter("s", "DATE", start),
        bigquery.ScalarQueryParameter("e", "DATE", end)])
    return dict(next(iter(c.query(q, job_config=cfg).result())))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--billing-dir", default="experiments/results/billing")
    p.add_argument("--start", default="2026-10-08", help="first day lab resources existed")
    p.add_argument("--end", default="2026-11-29", help="billing export date")
    a = p.parse_args()
    d = Path(a.billing_dir)
    start, end = date.fromisoformat(a.start), date.fromisoformat(a.end)
    files = sorted(d.glob("*Billing_Reports*.csv"))
    if not files:
        raise SystemExit(f"no Billing Reports CSV in {d}")
    bill = read_billing(files[-1])
    vol = volumes(start, end)
    days = (end - start).days + 1
    gross, net = bill["usage_cost_usd"], bill["net_unrounded_usd"]

    def ratio(x: float, n: float, k: float = 1.0) -> float | None:
        return round(x / n * k, 6) if n else None

    out = {
        "period": {"start": a.start, "end": a.end, "days": days,
                   "note": "billing export covers 2026-10-01..2026-11-30; costs for the last "
                           "~24 h may be incomplete (billing data latency)"},
        "observed": {"billing": bill, "volumes": vol},
        "derived": {
            "gross_per_month_usd": round(gross / days * DAYS_PER_MONTH, 4),
            "net_per_month_usd": round(net / days * DAYS_PER_MONTH, 6),
            "gross_per_1000_events_usd": ratio(gross, vol["events"], 1000),
            "gross_per_finding_usd": ratio(gross, vol["findings"]),
            "gross_per_day_usd": round(gross / days, 4),
            "note": "averages over the whole lab period: cost is mostly fixed (hourly inventory "
                    "scans, idle storage), so per-event figures are upper bounds on marginal cost",
        },
    }
    (d / "cost_summary.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print(json.dumps(out, indent=2, default=str))


if __name__ == "__main__":
    main()
