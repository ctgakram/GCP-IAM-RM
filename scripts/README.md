# Scripts

| Script | Purpose | Added in |
|---|---|---|
| `setup_gcp.{ps1,sh}` | Check prerequisites, enable bootstrap APIs, `terraform plan` for the lab | Phase 1 ✔ |
| `deploy.{ps1,sh}` | Build images with Cloud Build, pin by digest, `terraform plan` (and apply on request) | Phase 2 ✔ |
| `destroy_lab.{ps1,sh}` | Remove everything in the lab Terraform state (asks for confirmation) | Phase 1 ✔ |
| `export_ingestion_latency.py` | Turn ingestion logs into a latency CSV for `experiments/results/` | Phase 2 ✔ |
| `generate_test_events.py` | Synthetic event generator (owner_grant, editor_grant, public_bucket, ...) | Phase 3 |
| `seed_demo_data.py` | Demo findings (3 critical / 5 high / 8 medium / 5 low), marked synthetic | Phase 7 |
| `run_experiments.py` | Run experiment scenarios and write results to `experiments/results/` | Phase 12 |

Shell scripts target bash (Cloud Shell, Linux, macOS, or Git Bash/WSL on Windows).
