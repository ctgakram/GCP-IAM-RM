"""Phase 12: evaluate candidate refinements of ctx-1.0 for read-only exposure of sensitive data.

Known weakness (docs/risk-model.md section 6.1): a public bucket of sensitive data (STORAGE-002)
scores 69.5 (HIGH) with ctx-1.0 but 90 (CRITICAL) with the baseline, because privilege carries
30 % of the weight and read-only roles score low on privilege, although reading IS the harm.

Candidates (computed from the same component values; the deployed model is NOT changed):
  R-a  data-exposure override: for STORAGE-* findings with public/external exposure (>= 70) of a
       sensitive asset (asset sensitivity >= 80), privilege := asset sensitivity
  R-b  per-category weights: STORAGE-* findings use privilege 0.15, exposure 0.30, asset 0.30,
       scope 0.10, identity 0.10, contextual 0.05 (other rules keep ctx-1.0 weights)
  R-c  floor: rules whose static severity is CRITICAL score max(context, baseline)

Criteria, fixed before looking at results:
  1. target: the STORAGE-002 finding reaches the CRITICAL band
  2. collateral change on all OTHER findings: mean / max |delta| and Kendall's tau vs ctx-1.0
  3. Experiment 5 production-minus-development differences and Experiment 6 monotonicity kept

Status: COMPUTED (model outputs on labelled synthetic inputs).

Usage:
  python scripts/evaluate_refinements.py --out experiments/results/<dir>
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from compare_scoring import PROJECT, Stack, kendall_tau
from synthetic.experiments import experiment_5_pairs, experiment_6_ladder
from synthetic.scenarios import SCENARIOS, ScenarioContext, generate

STORAGE_WEIGHTS = {"privilege_severity": 0.15, "exposure_severity": 0.30,
                   "asset_sensitivity": 0.30, "scope_severity": 0.10, "identity_risk": 0.10,
                   "contextual_factor": 0.05}


def band(s: float) -> str:
    return "LOW" if s < 25 else "MEDIUM" if s < 50 else "HIGH" if s < 75 else "CRITICAL"


def variants(rule_id: str, a, weights: dict) -> dict[str, float]:
    comp = {k: c.value for k, c in a.components.items()}

    def total(c, w):
        return round(sum(w[k] * c[k] for k in w), 1)

    storage = rule_id.startswith("STORAGE-")
    ra = dict(comp)
    if storage and comp["exposure_severity"] >= 70 and comp["asset_sensitivity"] >= 80:
        ra["privilege_severity"] = comp["asset_sensitivity"]
    return {
        "ctx-1.0": a.risk_score,
        "R-a override": total(ra, weights),
        "R-b category weights": total(comp, STORAGE_WEIGHTS if storage else weights),
        "R-c CRITICAL floor": max(a.risk_score, a.baseline_score)
        if a.baseline_severity == "CRITICAL" else a.risk_score,
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    out = Path(p.parse_args().out)
    out.mkdir(parents=True, exist_ok=True)
    stack = Stack()
    w = dict(stack.model.weights)
    ctx = ScenarioContext(project_id=PROJECT)

    rows = []
    for name in sorted(SCENARIOS):
        for s in stack.scored(generate(name, ctx, event_id=f"syn-{name}-fixed")):
            v = variants(s.match.rule_id, s.assessment, w)
            rows.append({"set": "scenarios", "case": name, "rule_id": s.match.rule_id,
                         "baseline": s.assessment.baseline_score, **v})
    for dev, prod in experiment_5_pairs(PROJECT):
        for case in (dev, prod):
            a = stack.score_of(case.event, case.rule_id)
            rows.append({"set": "exp5", "case": case.name, "rule_id": case.rule_id,
                         "baseline": a.baseline_score, **variants(case.rule_id, a, w)})
    for case in experiment_6_ladder(PROJECT):
        a = stack.score_of(case.event, case.rule_id)
        rows.append({"set": "exp6", "case": case.name, "rule_id": case.rule_id,
                     "baseline": a.baseline_score, **variants(case.rule_id, a, w)})

    with (out / "refinement_scores.csv").open("w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0]))
        wr.writeheader()
        wr.writerows(rows)

    names = ["R-a override", "R-b category weights", "R-c CRITICAL floor"]
    scen = [r for r in rows if r["set"] == "scenarios"]
    target = next(r for r in scen if r["rule_id"] == "STORAGE-002")
    others = [r for r in scen if r is not target]
    e5 = [r for r in rows if r["set"] == "exp5"]
    e6 = [r for r in rows if r["set"] == "exp6"]
    summary = {}
    for n in ["ctx-1.0", *names]:
        d = [abs(r[n] - r["ctx-1.0"]) for r in others]
        summary[n] = {
            "storage002_score": target[n], "storage002_band": band(target[n]),
            "target_fixed": band(target[n]) == "CRITICAL",
            "others_mean_abs_delta": round(sum(d) / len(d), 2), "others_max_abs_delta": max(d),
            "others_changed": sum(1 for x in d if x > 0),
            "kendall_tau_all_vs_ctx": kendall_tau([r["ctx-1.0"] for r in scen], [r[n] for r in scen]),
            "exp5_differences": [round(e5[i + 1][n] - e5[i][n], 1) for i in range(0, len(e5), 2)],
            "exp6_monotonic": all(e6[i][n] <= e6[i + 1][n] for i in range(len(e6) - 1)),
            "exp6_scores": [r[n] for r in e6],
        }
    (out / "refinement_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
