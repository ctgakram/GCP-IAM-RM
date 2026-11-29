# Research methodology

How the research questions are answered, what is varied and held constant, which data are
used, and how every number in the report can be regenerated. Results are summarised here
only to point at their evidence. The report (`report/output/MCS_Project_Report.docx`,
Chapters 3, 7 and 8) discusses them.

**Rules followed throughout:**

- No fabricated results. Every number is **observed** in the lab project, **computed** by a
  script from recorded inputs, or **modelled** from observed inputs. Each result folder's
  README says which.
- No premature validation claims: the risk-model weights are expert judgement. They are
  examined, not validated.
- Safety by default: real IAM changes only with the project owner's approval, on purpose-built
  test resources, reverted by the experiment scripts.

## 1. Research questions and hypotheses

| ID | Question | Hypothesis |
|---|---|---|
| RQ1 | Can an event-driven GCP monitoring architecture detect selected IAM/configuration misconfigurations with low detection latency? | **H1**: it detects them substantially faster than a periodic inspection baseline |
| RQ2 | Does contextual risk scoring differentiate the security significance of similar IAM violations on different asset contexts? (primary contribution) | **H2**: the context-aware model produces more differentiated prioritisation than static rule severity |
| RQ3 | Can controlled automated remediation reduce response latency for predefined high-risk configurations? | **H3**: it reduces response latency for selected scenarios |
| RQ4 | What operational cost does the architecture have under laboratory workloads? | – (descriptive) |

## 2. Variables

| Question | Independent (experimental) variables | Dependent variables (metrics) |
|---|---|---|
| RQ1 / H1 | change type (Owner, Editor, public bucket, SA key, context pair); detection path (audit log vs inventory scan); for the baseline, the scan interval | latency event → ingestion → analyzer → finding (min, median, mean, p95, max); TP, FP, FN, precision, recall, F1; alert latency |
| RQ2 / H2 | scoring model (static baseline vs `ctx-1.0`); asset context (environment, sensitivity); identity type; component weights (sensitivity analysis) | distinct scores, severity-band changes, score difference per context pair, component contributions, Kendall's τ under weight changes |
| RQ3 / H3 | remediation mode (dry run vs execute); execution switch | time per step (detection, dry run, approval, execution, verification), outcome |
| RQ4 | event volume, time | cost before/after credits per month, per 1,000 events, per finding |
| Throughput (spec §36) | batch size (100–10,000), workload (unique vs repeat), duplicate share | drain time, events/s, latency percentiles, HTTP status mix, dead letters, instances, CPU/memory |

**Controlled variables:**

- One GCP project, `us-central1`, no organisation node. The project is treated as production
  (team decision).
- The same rule set (10 rules) and risk model (`ctx-1.0`) in every experiment. Weights are in
  `backend/config/risk_model.yaml`.
- The same deployment for each experiment set. Phases 10 and 12 ran at max 3 analyzer
  instances; Phase 11 raised it to 10 (D83).
- The same internal identity list (`backend/config/identities.yaml`).
- Test principals are service accounts without keys. Test buckets are empty and labelled
  explicitly.
- Remediation is off (`REMEDIATION_ENABLED=false`, `DRY_RUN=true`), except during the
  Experiment 7 batch.
- Data Access audit logs are not enabled.

## 3. Datasets and scenarios

| Set | What | Labels / ground truth | Location |
|---|---|---|---|
| Synthetic scenarios | 11 labelled events covering every rule + 1 negative control (`source=SYNTHETIC`) | `EXPECTED_RULES` in `backend/synthetic/scenarios.py` | `backend/synthetic/scenarios.py`; results `experiments/results/2026-10-08-phase4-rules/` |
| Exp. 1–5 (real) | real IAM/bucket changes in the lab, 20/20/20/5/5×2 runs, each reverted | by design (rule definitions in `docs/security-rules.md`), see `scripts/analyze_detection_quality.py` | `experiments/results/2026-11-28-phase12-experiments/` |
| Exp. 6 (computed) | compound exposure ladder | – | `experiments/results/2026-10-08-phase5-scoring/` |
| Exp. 7 (real) | remediation of a public test bucket, 10 runs | expected end state: no public member, VERIFIED | `experiments/results/2026-11-28-phase12-experiments/remediation_*` |
| H1 baseline | 720 scheduled scans over 30 days (durations from Cloud Run request logs) | – | `h1_baseline.csv`, `scan_requests.csv` |
| Benchmark | synthetic batches 100–10,000 (5% duplicates) + 1,000-event contention batch | – | `experiments/results/2026-11-29-phase10-benchmark/` |
| Cost | Cloud Billing report export, 2026-10-08 – 2026-11-29 | – | `experiments/results/billing/` |

The synthetic scenarios were written together with the rules. They show that the deployed
system behaves as specified; they are **not** independent evidence of real-world accuracy.

## 4. Measurement procedure

- **Latency** uses server-side timestamps only, joined by the event ID the runner recorded:
  - audit-log `event_time`;
  - ingestion `receive_time`;
  - analyzer `processed_at` (BigQuery `events`);
  - finding `recorded_at` (`findings_history`);
  - alert `sent_at` (`alert_history`);
  - remediation record timestamps.

  The laptop clock is used only for pacing. The benchmark is the exception: it uses
  publish time as `event_time`, with the clock offset measured at −0.55 s.
- **Statistics:** min, median, mean, p95 (nearest rank), max. No significance tests: samples
  are small and runs are not independent (the same test resource is reused).
- **Detection quality:** TP/FP/FN are counted per rule against the ground truth. A revert event
  with no match counts as a true negative.
- **Risk model:** both models score the same inputs (`scripts/compare_scoring.py`), with
  a sensitivity analysis (each weight ×0.5 and ×1.5, renormalised; maximum and mean score
  change, Kendall's τ of the ranking). Refinement candidates are
  scored by `scripts/evaluate_refinements.py`.
- **Throughput:** each batch is published in one burst; the analysis reads BigQuery for
  completion and latency, Cloud Run request logs for status codes, and Cloud Monitoring for
  instances, CPU, memory and dead letters. Results are recomputed after the run because of
  BigQuery visibility lag (D82).
- **Cost:** the Billing report export, grouped by project. Volumes come from BigQuery.
  Derived per-unit values are labelled as estimates.

## 5. Evaluation and reproduction

| Result | Script | Output | Figure |
|---|---|---|---|
| Detection latency (RQ1) | `scripts/experiment_detection.py`, `scripts/analyze_phase12.py` | `latency_runs.csv`, `latency_summary.csv` | `fig_p12_detection_latency.png` |
| H1 comparison | `scripts/analyze_phase12.py` | `h1_baseline.csv` | `fig_p12_h1_comparison.png` |
| Detection quality, synthetic | `scripts/evaluate_detection.py` | `phase4-rules/synthetic/` | `fig_detection_quality.png` |
| Detection quality, real lab events | `scripts/analyze_detection_quality.py` | `2026-11-29-phase13-detection-quality/` | `fig_detection_quality.png` |
| Alert latency | `scripts/analyze_phase12.py` | `alerts.csv` | `fig_alert_latency.png` |
| Static vs contextual scores (RQ2) | `scripts/compare_scoring.py` | `phase5-scoring/` | `fig_baseline_vs_context.png`, `fig_experiment5_context_pairs.png`, `fig_experiment6_compound.png`, `fig_component_contributions.png`, `fig_sensitivity.png` |
| Refinements | `scripts/evaluate_refinements.py` | `refinement_*` | `fig_p12_refinements.png` |
| Remediation latency (RQ3) | `scripts/experiment_remediation.py`, `scripts/analyze_phase12.py` | `remediation_*` | `fig_p12_remediation_steps.png`, `fig_remediation_latency.png` |
| Throughput | `scripts/benchmark_lab.py`, `benchmark_local.py`, `analyze_phase10.py` | `phase10-benchmark/` | `fig_p10_throughput_latency.png`, `fig_p10_responses.png` |
| Cost (RQ4) | `scripts/analyze_cost.py` | `billing/cost_summary.json` | table in the report |

Regenerate every figure with `report\.venv\Scripts\python.exe report\make_figures.py`, and
the report with `report\.venv\Scripts\python.exe report\build_report.py`.

**False-positive comparison, static vs contextual.** Both models score the *same* findings:
the rules decide what is a finding, the model only decides its score. Detection false
positives are therefore identical by construction (0 in both evaluation sets). The
difference between the models is in prioritisation, shown by the score and band
comparisons under RQ2.

**Cost by component.** The available Billing export is grouped by project only, so cost per
service (Cloud Run, Pub/Sub, Firestore, BigQuery) is not observed. A per-service breakdown
needs a Billing report exported grouped by service.

## 6. Threats to validity

These are summarised here; see [limitations.md](limitations.md) for the full list.

- **Internal validity:**
  - The scenarios and rules have the same authors.
  - Repetitions reuse one test resource, so the runs are not independent.
  - Audit-log delivery latency is controlled by Google.
- **External validity:** one small lab project on one cloud, with internal test principals.
- **Construct validity:**
  - There are no ground-truth risk labels, so "better prioritisation" means more
    differentiated and context-consistent ordering, not proven correctness.
  - The approval in Experiment 7 was scripted, so it does not measure human response time.
