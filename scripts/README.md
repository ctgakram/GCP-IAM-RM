# Scripts

| Script | Purpose | Added in |
|---|---|---|
| `setup_gcp.sh` | Check prerequisites, authenticate, enable bootstrap APIs, run Terraform for the lab | Phase 1 |
| `deploy.sh` | Build images, push to Artifact Registry, deploy Cloud Run services | Phase 2 |
| `destroy_lab.sh` | Safely remove all lab resources (label-filtered) | Phase 1 |
| `generate_test_events.py` | Synthetic event generator (owner_grant, editor_grant, public_bucket, ...) | Phase 3 |
| `seed_demo_data.py` | Demo findings (3 critical / 5 high / 8 medium / 5 low), marked synthetic | Phase 7 |
| `run_experiments.py` | Run experiment scenarios and write results to `experiments/results/` | Phase 12 |

Shell scripts target bash (Cloud Shell, Linux, macOS, or Git Bash/WSL on Windows).
