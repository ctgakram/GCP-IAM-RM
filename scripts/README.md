# Scripts

Run Python scripts from the repository root with the backend virtualenv
(`backend\.venv\Scripts\python.exe scripts\<name>.py`) and Application Default Credentials
(`gcloud auth application-default login`) where GCP is needed. Every script prints its usage
with `--help` or in its docstring. Scripts that change real resources revert what they change.

## Setup, deployment, operations

| Script | Purpose |
|---|---|
| `setup_gcp.{ps1,sh}` | Check prerequisites, enable bootstrap APIs, `terraform plan` for the lab |
| `deploy.{ps1,sh}` | Build images with Cloud Build (as `secmon-deployer`), pin by digest, `terraform plan` (`-Apply` applies the saved plan) |
| `destroy_lab.{ps1,sh}` | List / remove experiment test resources (exact name patterns), then `terraform destroy` (asks for confirmation) |
| `start_local.ps1` | API + dashboard on the laptop (`-Data lab` real lab data via ADC, `-Data demo` offline) |
| `set_alert_secret.ps1` | Put the Slack webhook or SMTP password into Secret Manager (never on disk) |
| `replay_dead_letters.py` | List / replay dead-lettered events by event-ID prefix (same logic as the scheduled replay) |
| `run_integration_tests.ps1` | Start the emulators, run the integration tests, stop the emulators |

## Events and data

| Script | Purpose |
|---|---|
| `generate_test_events.py` | Labelled synthetic events (`source=SYNTHETIC`): print, write JSONL or publish (`--duplicate`, `--invalid`) |
| `seed_demo_data.py` | Demo findings through the real pipeline (3 critical / 5 high / 8 medium; LOW not reachable, reported) |
| `scan_current_state.py` | Cloud Asset Inventory snapshot → `ASSET_INVENTORY` events (`--evaluate` locally, `--publish`) |

## Experiments and analysis

| Script | Purpose | Results |
|---|---|---|
| `evaluate_detection.py` | TP / FP / FN, precision, recall of labelled synthetic runs (BigQuery) | `…-phase4-rules/synthetic/` |
| `compare_scoring.py` | Baseline vs context-aware scores, Exp. 5 / 6 inputs, weight sensitivity (local) | `…-phase5-scoring/` |
| `export_latency.py` | Ingestion / analyzer log latencies → CSV + summary | `…-phase2/3…` |
| `experiment_detection.py` | Exp. 1–5: real changes in the lab, reverted, repeated | `…-phase12-experiments/` |
| `experiment_remediation.py` | Exp. 7: public test bucket → proposal → dry run → approval → outcome | `…-phase12-experiments/` |
| `analyze_phase12.py` | Latencies (server-side timestamps), alerts, reliability, H1 baseline, remediation steps | `…-phase12-experiments/` |
| `evaluate_refinements.py` | Candidate risk-model refinements (R-a, R-b, R-c) on labelled inputs | `…-phase12-experiments/refinement_*` |
| `analyze_detection_quality.py` | Precision / recall / F1 on the real Phase 12 lab events | `…-phase13-detection-quality/` |
| `benchmark_local.py` | Throughput of the analyzer in process (100–10,000 events) | `…-phase10-benchmark/local/` |
| `benchmark_lab.py` | Throughput of the deployed pipeline; `cleanup` removes benchmark data | `…-phase10-benchmark/lab/` |
| `analyze_phase10.py` | Combine benchmark runs with BigQuery, request logs and Cloud Monitoring | `…-phase10-benchmark/` |
| `analyze_cost.py` | Cost (RQ4) from the Billing report export + volumes from BigQuery | `experiments/results/billing/` |

Figures and the report are regenerated from these results by `report/make_figures.py` and
`report/build_report.py` (report virtualenv).

Shell scripts target bash (Cloud Shell, Linux, macOS, or Git Bash / WSL on Windows).
