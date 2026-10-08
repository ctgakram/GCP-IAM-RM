# Scripts

| Script | Purpose | Added in |
|---|---|---|
| `setup_gcp.{ps1,sh}` | Check prerequisites, enable bootstrap APIs, `terraform plan` for the lab | Phase 1 ✔ |
| `deploy.{ps1,sh}` | Build images with Cloud Build, pin by digest, `terraform plan` (and apply on request) | Phase 2 ✔ |
| `destroy_lab.{ps1,sh}` | Remove everything in the lab Terraform state (asks for confirmation) | Phase 1 ✔ |
| `export_latency.py` | Turn ingestion/analyzer logs into a latency CSV with summary stats | Phase 3 ✔ |
| `generate_test_events.py` | Synthetic events for 7 scenarios; print, write JSONL, or publish (`--duplicate`, `--invalid`) | Phase 3 ✔ |
| `run_integration_tests.ps1` | Start emulators, run integration tests, stop emulators | Phase 3 ✔ |
| `scan_current_state.py` | Cloud Asset Inventory snapshot → `ASSET_INVENTORY` events (`--evaluate` locally, `--publish` to the pipeline) | Phase 4 ✔ |
| `compare_scoring.py` | Baseline vs context-aware scores, Experiment 5/6 inputs, weight sensitivity analysis (local, no GCP) | Phase 5 ✔ |
| `evaluate_detection.py` | Detection quality (TP/FP/FN, precision, recall) of labelled synthetic runs, from BigQuery | Phase 4 ✔ |
| `seed_demo_data.py` | Demo findings from the real pipeline (3 critical / 5 high / 8 medium; LOW not reachable, reported); preview or `--publish` | Phase 7 ✔ |
| `start_local.ps1` | Start API + dashboard locally (`-Data lab` real lab data, `-Data demo` offline) | Phase 7 ✔ |
| `run_experiments.py` | Run experiment scenarios and write results to `experiments/results/` | Phase 12 |

Shell scripts target bash (Cloud Shell, Linux, macOS, or Git Bash/WSL on Windows).
