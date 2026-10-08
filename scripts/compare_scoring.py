"""Static vs context-aware risk scores, and weight sensitivity analysis (brief section 35).

Runs the real rules and risk model locally on labelled synthetic inputs (no GCP calls):
  A. every scenario: baseline vs context-aware score per finding
  B. Experiment 5 pairs: the same violation on a development vs production asset
  C. Experiment 6 ladder: risk factors added one at a time
  D. sensitivity: each weight scaled x0.5 and x1.5 (then renormalised); score changes and
     ranking agreement (Kendall's tau) with the default model

Outputs are MODEL OUTPUTS on synthetic inputs (status: COMPUTED). They describe how the model
behaves, not how accurate it is in the real world.

Usage (repository root, backend virtualenv):
  python scripts/compare_scoring.py [--out experiments/results/<run>/]
"""

import argparse
import csv
import sys
from itertools import combinations
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from common.config import Settings  # noqa: E402
from risk.config import load_risk_model  # noqa: E402
from risk.engine import RiskEngine  # noqa: E402
from rules.config import load_platform_config  # noqa: E402
from rules.engine import build_rule_engine  # noqa: E402
from services.context import AssetClassifier, ContextEnricher  # noqa: E402
from services.identity import IdentityClassifier  # noqa: E402
from synthetic.experiments import experiment_5_pairs, experiment_6_ladder  # noqa: E402
from synthetic.scenarios import SCENARIOS, ScenarioContext, generate  # noqa: E402

PROJECT = "lab-project"


class Stack:
    def __init__(self, model=None):
        settings = Settings(gcp_project_id=PROJECT, gcp_project_number="123")
        config = load_platform_config(settings.config_dir)
        self.model = model or load_risk_model(settings.config_dir)
        self.rules = build_rule_engine(settings, config)
        self.enricher = ContextEnricher(AssetClassifier(config.assets))
        identities = IdentityClassifier(config.identities, PROJECT, "123")
        self.risk = RiskEngine(self.model, config.rules, identities, settings.severity_thresholds)

    def scored(self, event):
        ctx = self.enricher.enrich(event)
        return self.risk.score_all(self.rules.evaluate(event, ctx), event, ctx)

    def score_of(self, event, rule_id):
        return next(s.assessment for s in self.scored(event) if s.match.rule_id == rule_id)


def kendall_tau(a: list[float], b: list[float]) -> float:
    concordant = discordant = 0
    for i, j in combinations(range(len(a)), 2):
        s = (a[i] - a[j]) * (b[i] - b[j])
        concordant += s > 0
        discordant += s < 0
    pairs = concordant + discordant
    return round((concordant - discordant) / pairs, 4) if pairs else 1.0


def write_csv(out: Path | None, name: str, rows: list[dict]) -> None:
    if out and rows:
        with (out / name).open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", help="directory for CSV outputs")
    args = parser.parse_args()
    out = Path(args.out) if args.out else None
    if out:
        out.mkdir(parents=True, exist_ok=True)

    stack = Stack()
    print(f"model {stack.model.model_version}; weights {stack.model.weights}\n")

    # A. all scenarios
    rows, corpus = [], []
    ctx = ScenarioContext(project_id=PROJECT)
    for name in sorted(SCENARIOS):
        event = generate(name, ctx, event_id=f"syn-{name}-fixed")
        for s in stack.scored(event):
            a = s.assessment
            rows.append(
                {
                    "scenario": name,
                    "rule_id": s.match.rule_id,
                    "baseline_score": a.baseline_score,
                    "baseline_severity": a.baseline_severity,
                    "context_score": a.risk_score,
                    "context_severity": a.severity,
                    **{k: c.value for k, c in a.components.items()},
                }
            )
            corpus.append((name, s.match.rule_id, event))
    print("A. scenarios (baseline -> context-aware)")
    for r in rows:
        print(
            f"  {r['scenario']:<28} {r['rule_id']:<12} {r['baseline_score']:>5} "
            f"{r['baseline_severity']:<9} -> {r['context_score']:>5} {r['context_severity']}"
        )
    distinct_base = len({r["baseline_score"] for r in rows})
    distinct_ctx = len({r["context_score"] for r in rows})
    print(
        f"  distinct values: baseline {distinct_base}, context-aware {distinct_ctx} "
        f"(of {len(rows)} findings)\n"
    )
    write_csv(out, "scenario_scores.csv", rows)

    # B. Experiment 5
    rows5 = []
    print("B. Experiment 5 (same violation; development vs production)")
    for dev, prod in experiment_5_pairs(PROJECT):
        d, p = stack.score_of(dev.event, dev.rule_id), stack.score_of(prod.event, prod.rule_id)
        rows5.append(
            {
                "case_dev": dev.name,
                "case_prod": prod.name,
                "rule_id": dev.rule_id,
                "baseline_dev": d.baseline_score,
                "baseline_prod": p.baseline_score,
                "context_dev": d.risk_score,
                "context_prod": p.risk_score,
                "difference": round(p.risk_score - d.risk_score, 1),
            }
        )
        print(
            f"  {dev.rule_id:<12} baseline {d.baseline_score} vs {p.baseline_score} | "
            f"context {d.risk_score} ({d.severity}) vs {p.risk_score} ({p.severity})  "
            f"[{prod.name.split(' / ')[0]}]"
        )
    write_csv(out, "experiment5_context_pairs.csv", rows5)

    # C. Experiment 6
    rows6 = []
    print("\nC. Experiment 6 (compound exposure ladder)")
    for case in experiment_6_ladder(PROJECT):
        a = stack.score_of(case.event, case.rule_id)
        rows6.append(
            {
                "step": case.name,
                "rule_id": case.rule_id,
                "baseline_score": a.baseline_score,
                "context_score": a.risk_score,
                "context_severity": a.severity,
                **{k: c.value for k, c in a.components.items()},
            }
        )
        print(
            f"  {case.name:<52} baseline {a.baseline_score} | context {a.risk_score} {a.severity}"
        )
    write_csv(out, "experiment6_compound_ladder.csv", rows6)

    # D. sensitivity analysis
    default_scores = [stack.score_of(e, rid).risk_score for _, rid, e in corpus]
    rows_s = []
    print("\nD. weight sensitivity (each weight x0.5 / x1.5, renormalised)")
    for weight in stack.model.weights:
        for factor in (0.5, 1.5):
            weights = dict(stack.model.weights)
            weights[weight] *= factor
            variant = Stack(stack.model.with_weights(weights, f"+{weight}x{factor}"))
            scores = [variant.score_of(e, rid).risk_score for _, rid, e in corpus]
            deltas = [abs(x - y) for x, y in zip(scores, default_scores, strict=True)]
            row = {
                "weight": weight,
                "factor": factor,
                "max_abs_score_change": round(max(deltas), 1),
                "mean_abs_score_change": round(sum(deltas) / len(deltas), 2),
                "kendall_tau_vs_default": kendall_tau(default_scores, scores),
            }
            rows_s.append(row)
            print(
                f"  {weight:<20} x{factor:<4} max |Δ| {row['max_abs_score_change']:>5}  "
                f"mean |Δ| {row['mean_abs_score_change']:>5}  tau {row['kendall_tau_vs_default']}"
            )
    write_csv(out, "sensitivity_analysis.csv", rows_s)
    if out:
        print(f"\nwrote CSVs to {out}")


if __name__ == "__main__":
    main()
