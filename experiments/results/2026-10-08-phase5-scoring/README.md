# Phase 5 risk-model behaviour (2026-10-08)

**Data status: COMPUTED.** These are outputs of risk model `ctx-1.0` on labelled synthetic
inputs, produced locally (no GCP) by:

```powershell
backend\.venv\Scripts\python.exe scripts\compare_scoring.py --out experiments\results\2026-10-08-phase5-scoring
```

They describe how the model behaves. They are **not** measurements of real-world accuracy,
and they don't confirm the hypotheses. That requires the experiments in Phase 12.

| File | Content |
|---|---|
| `scenario_scores.csv` | baseline vs context-aware score and the six components for each of the 14 findings from the 11 scenarios |
| `experiment5_context_pairs.csv` | the same violation on development vs production assets (4 pairs) |
| `experiment6_compound_ladder.csv` | risk factors added one at a time (4 steps) |
| `sensitivity_analysis.csv` | each weight ×0.5 / ×1.5 (renormalised): max/mean absolute score change and Kendall's τ vs the default |

The summary and interpretation are in `docs/risk-model.md` §5–6, including the observed
under-rating of read-only exposure of sensitive data (STORAGE-002: 69.5 context-aware vs
90 baseline).
