# Implementation plan

Each phase leaves the repository in a runnable, tested state. A phase is only marked
complete after its verification steps have actually been run.

| Phase | Goal | Key deliverables | Exit criteria |
|---|---|---|---|
| 0 | Repository & architecture | Monorepo structure, README, architecture doc, backend/frontend/Terraform skeletons, test framework, checklist | Backend tests pass; frontend typechecks/builds; `terraform validate` passes |
| 1 | Terraform & GCP foundation | `apis`, `iam`, `artifact-registry`, `pubsub` (+DLQ), `firestore`, `bigquery` modules; `setup_gcp.sh`, `destroy_lab.sh`; `docs/iam.md`; `docs/deployment.md` | `terraform apply` succeeds in the lab project; resources visible; destroy works |
| 2 | Event ingestion | CloudEvent parsing, audit-log normalization, Pub/Sub publisher, Eventarc triggers, Cloud Run deploy, `deploy.sh` | A real IAM change in the lab produces a normalized message on Pub/Sub |
| 3 | Pub/Sub pipeline | Analyzer push endpoint, dedup, retry/dead-letter, synthetic event generator, emulator integration test | Duplicate delivery creates one processing record; poison message lands in DLQ |
| 4 | Rule engine | Rule registry + 10 rules (IAM-001..005, SA-001..002, STORAGE-001..002, NET-001), context enricher, framework mapping data | Unit test per rule (positive + negative cases) |
| 5 | Risk scoring | Baseline model, context-aware weighted model, configurable weights (`risk_model.yaml`), explanation, `docs/risk-model.md` | Experiment 5 (dev vs prod) gives different scores in tests |
| 6 | Persistence | Firestore + BigQuery repositories, finding lifecycle, history tables | Findings survive restarts; history rows are partitioned |
| 7 | API & dashboard | REST endpoints (brief §26), dashboard pages, "Why this score?", demo seed data, auth design | Dashboard shows seeded and live findings |
| 8 | Alerting | NotificationProvider, Email + Slack, thresholds, grouping | Critical/high finding triggers exactly one grouped alert |
| 9 | Controlled remediation | Policy engine, allowlist, dry-run, approval endpoint, verification, records, rollback where practical | Experiment 7 runs end-to-end in dry-run, then approved mode, in the lab |
| 10 | Testing & benchmarks | Integration, performance harness (100–10,000 events), metric collection | Benchmark results written to `experiments/results/` |
| 11 | Security hardening | Threat model, authn/authz, rate limiting, security tests | Security test suite passes |
| 12 | Research experiments | Experiments 1–7, sensitivity analysis, cost measurement | Measured results and figures regenerated from data |
| 13 | Documentation & thesis material | All docs (brief §45), figures, limitations | A fresh developer can install, deploy, test and destroy from the docs |

## Inputs needed from the project team

| Needed by | Item |
|---|---|
| Phase 1 | Dedicated lab GCP project ID, region, billing enabled, `gcloud` + Terraform installed and authenticated |
| Phase 8 | Slack incoming-webhook URL and the email sending method/recipient (stored in Secret Manager, never in git) |
| Phase 7/11 | Decision on dashboard authentication mechanism (default proposal documented in Phase 7) |
