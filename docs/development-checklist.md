# Development checklist

Tick an item only after it has been verified (tests run / resource observed).

## Phase 0: Repository & architecture
- [x] Repository structure (backend, frontend, terraform, scripts, tests, docs, experiments)
- [x] README, architecture document, implementation plan, decision log
- [x] Backend skeleton: config (safe defaults), JSON logging, models, rule interface, severity bands, 4 service apps with health checks
- [x] Backend unit tests written
- [x] Frontend skeleton: layout, navigation, 10 routes, types, API client, severity helper + test
- [x] Terraform skeleton: lab environment + 9 module stubs, `terraform.tfvars.example`
- [x] docker-compose for local development, CI workflow
- [x] Backend `ruff check` clean and `pytest` green: 33 passed, 99% coverage (Python 3.12.10, verified 2026-10-07)
- [x] All 4 backend services start locally and `/health` (`/api/health`) returns OK with dry-run on
- [x] Frontend `npm install`, `typecheck`, `test` (9 passed), `build` pass (Node 24.19.0, Next 15.5)
- [x] Dashboard serves all routes locally (`npm start`, port 3000); security headers present
- [x] `terraform fmt -check` + `terraform validate` pass (done in Phase 1)
- [ ] Docker Compose stack: needs Docker Desktop (optional)
- [x] git repository initialised and first commit made

## Phase 1: Terraform & GCP foundation
- [x] Lab project ID and region supplied (`mcs-capstone-511004`, `us-central1`)
- [x] Provider version pinned after checking current release (hashicorp/google 8.6.0, lock file covers Windows/Linux/macOS)
- [x] apis, iam, artifact-registry, pubsub (+DLQ), firestore, bigquery modules
- [x] `docs/iam.md` (every role + justification)
- [x] `scripts/setup_gcp.{ps1,sh}`, `scripts/destroy_lab.{ps1,sh}`, `docs/deployment.md`
- [x] `terraform apply` verified in lab: 41 resources created 2026-10-08, independently confirmed with gcloud/bq, follow-up plan shows no drift
- [ ] `destroy_lab` exercised end-to-end (deferred: would delete the working lab; run before final submission or when tearing down)

## Phase 2: Event ingestion
- [x] Audit-log CloudEvent → NormalizedSecurityEvent parser (+ tests with sample payloads modelled on real lab logs)
- [x] Pub/Sub publisher, Eventarc triggers (6, global), Cloud Run deployment, `deploy.{ps1,sh}`
- [x] Real lab IAM changes observed on Pub/Sub: 9/9 events, 5 of 6 trigger types, 2026-10-08 (`experiments/results/2026-10-08-phase2-ingestion-smoke/`)
- [x] Ingestion not reachable from the internet (404 anonymous and authenticated)
- [ ] `CreateServiceAccountKey` trigger exercised (deferred to the SA-001/SA-002 experiments: creates real credentials)

## Phase 3: Pub/Sub pipeline
- [x] Analyzer push endpoint, Firestore dedup (claim + lease, TTL), BigQuery event store
- [x] Push subscription with OIDC auth, retry policy, dead-letter after 5 attempts
- [x] Synthetic event generator (7 scenarios, `--duplicate`, `--invalid`)
- [x] Emulator integration tests: 5 pass (Pub/Sub push → analyzer → Firestore)
- [x] Verified in lab 2026-10-08: 7/7 synthetic processed, duplicate processed once, malformed message dead-lettered after 5 attempts, real event end to end in 9.8 s (`experiments/results/2026-10-08-phase3-analyzer-pipeline/`)

## Phase 4: Rule engine
- [x] Rule engine and 10 rules (IAM-001..005, SA-001..002, STORAGE-001..002, NET-001) with positive/negative tests
- [x] Context enricher: asset classification YAML, live bucket lookup, identity classification
- [x] CIS GCP 3.0 / NIST SP 800-53 / NIST CSF 2.0 mappings with sources and versions (`docs/security-rules.md`)
- [x] 11 labelled synthetic scenarios (every rule plus a negative control) and `evaluate_detection.py`
- [x] Lab: synthetic 11/11 correct (TP 14, FP 0, FN 0); real public bucket detected (STORAGE-001, 11.1 s)
- [x] Compute Engine enabled; audit-log blind spot for provider defaults documented
- [x] Cloud Asset Inventory current-state scan: detected default SSH/RDP (NET-001) and compute SA Editor (IAM-002); re-scan deduplicated
- [ ] Scheduled scan (Cloud Scheduler / Cloud Run job) under a service identity (Phase 6/10)
- [ ] Narrow `roles/iam.securityReviewer` (when the scan runs as the analyzer)

## Phase 5: Risk scoring
- [x] Baseline (static severity) and context-aware model `ctx-1.0`; weights and scales in `risk_model.yaml` (validated)
- [x] Explanation per component (value, weight, contribution, reason) and top-3 contributors
- [x] `docs/risk-model.md`: formula, scales, worked example (85.5, unit-tested), properties and limitations
- [x] Experiment 5/6 inputs (`synthetic/experiments.py`), `compare_scoring.py` with weight sensitivity analysis (results: `experiments/results/2026-10-08-phase5-scoring/`)
- [x] Deployed: every finding scored; BigQuery `risk_history` gets baseline + context rows (verified 14 + 14); cloud scores identical to local model
- [x] Fixed: log `severity` field collision with Cloud Logging (findings were logged as CRITICAL log entries)
- [ ] Decide on the STORAGE-002 under-rating (read exposure of sensitive data) → evaluate refinements in Phase 12

## Phase 6: Persistence
- [x] Firestore `findings` + `assets`; transactional, idempotent upserts (`repositories/findings.py`)
- [x] Lifecycle: 7 states, allowed transitions, auto-resolve (removed binding / snapshot / firewall fix or delete), REOPENED
- [x] BigQuery `findings_history` (partitioned, 90-day expiry; created in Phase 1)
- [x] Scheduled inventory scan: Cloud Scheduler hourly → analyzer `/scan`
- [x] Tests: 219 unit tests, 6 emulator integration tests (incl. Firestore finding round trip)
- [x] Lab: scan created 5 real findings; real STORAGE-001 lifecycle OPEN → RESOLVED → REOPENED → RESOLVED recorded; 14 synthetic findings
- [ ] Auto-resolve for deleted service-account keys (add `DeleteServiceAccountKey` trigger)

## Phase 7: API & dashboard
- [x] REST endpoints (all from brief §26 + /me, finding status, settings) with OpenAPI; `docs/api.md`
- [x] Dashboard: 10 pages incl. finding detail with "Why this score?", event timeline, lifecycle actions, baseline vs context everywhere
- [x] Demo data via the real pipeline: 3 critical / 5 high / 8 medium; LOW = 0 (not reachable with ctx-1.0, reported)
- [x] Auth: IAP JWT verification + admin/viewer roles; local developer mode refused on Cloud Run
- [x] Tests: 235 backend unit tests (16 API), frontend typecheck + build; all pages verified against real lab data
- [x] 7b: `secmon-api` + `secmon-dashboard` (IAP) deployed; API verified IAM-protected (anonymous 403; token without IAP identity 401)
- [ ] 7b: OAuth consent configured by the project owner (console, one-time) → sign-in verified end to end

## Phase 8: Alerting
- [x] NotificationProvider: Slack (webhook), Email (SMTP/STARTTLS), Log; retries; secrets from Secret Manager
- [x] Policy (`alerting.yaml`): CRITICAL/HIGH immediate, MEDIUM daily digest, LOW dashboard only
- [x] Storm prevention: per-event grouping, 6 h cooldown, per-(event, channel) idempotency, hourly cap; outcomes recorded
- [x] Alert records in Firestore + BigQuery; finding timeline shows alerts; Analytics shows alert latency
- [x] Tests: 251 unit (16 alerting) + 7 emulator integration
- [x] Lab: real public-bucket change → exactly one HIGH alert despite duplicate Eventarc delivery; alert latency 43.6 s (`experiments/results/2026-10-19-phase8-alerting/`)
- [ ] Real Slack / email delivery (needs webhook / SMTP details from the team; then re-measure latency)

## Phase 9: Controlled remediation
- [x] Policy (`remediation.yaml`): allowlisted rule → predefined action, score ≥ 50, environment, synthetic excluded, approval mandatory
- [x] Allowlist: bucket `secmon-remtest-*` + live label `secmon-remediation=allowed`; IAM condition on the only write role
- [x] Flow: proposal (analyzer) → dry run (remediation service) → admin approval (API) → re-check → action → verification → finding REMEDIATED → RESOLVED
- [x] Records in Firestore `remediations` (original/intended/resulting state, who, when, success, audit trail, rollback commands) + BigQuery `remediation_history`
- [x] Dashboard: Remediations page (approve/reject), finding detail remediation card, Settings → policy
- [x] Tests: 268 unit (16 remediation) + 7 emulator integration
- [x] Lab: Experiment 7 dry-run → BLOCKED; execute → VERIFIED, event → verified secure state 48.6 s (`experiments/results/2026-10-29-phase9-remediation/`); execution switched off again

## Phase 10: Testing & benchmarks
- [x] Benchmark workload (`synthetic/workload.py`, unique/repeat, duplicates) + 20 unit tests
- [x] Local harness (`benchmark_local.py`): 100–10,000 events × 3, 0 errors, ~150–206 events/s on one core
- [x] Lab harness (`benchmark_lab.py`): 5 sizes + contention batch through the deployed pipeline; request logs + Cloud Monitoring (`analyze_phase10.py`)
- [x] Lab: ≤ 1,000 events exactly once, no failed requests; 5,000 processed after 2,770 aborted / 325 × 429 retried; 10,000: 29 events dead-lettered (0.29%), recovered with `replay_dead_letters.py`
- [x] Benchmark data cleaned from Firestore (verified: 36 findings as before)
- [ ] Capacity hardening (more instances / backoff / DLQ alert + automated replay): team decision (D83)

## Phase 11: Security hardening
- [x] Threat model of the platform (`docs/threat-model.md`, T1–T11 with controls, tests, residual risks)
- [x] Security tests (`backend/tests/security/`, 51) + CSRF guard tests (`frontend/lib/proxy-guard.test.ts`)
- [x] Fixed: CSRF / dot segments in the dashboard proxy (D85); Slack alert injection (D86)
- [x] API per-user rate limits (D87); API and dashboard security headers, CORS without credentials (D88)
- [x] Reviews: live IAM vs Terraform, secret scan of git history, `pip-audit` (0), `npm audit` (5 → 0)
- [x] Capacity hardening D83 in code + Terraform: max 10 instances, backoff ≤ 600 s, scheduled dead-letter replay, dead-letter alert
- [x] Deployed (6 added, 4 changed) and verified end to end: malformed test message dead-lettered, kept by the replay job, Monitoring metric recorded (`experiments/results/2026-11-29-phase11-security/`)

## Phase 12: Research experiments
- [x] Runner + analysis with server-side timestamps (`experiment_detection.py`, `analyze_phase12.py`)
- [x] Exp. 1–3 (n = 20 each; 1 run lost to a laptop DNS outage, no change made), Exp. 4 (n = 5, SA-002), Exp. 5 on real labelled buckets (5 pairs): 74 detections, median 4.76 s, p95 12.16 s
- [x] Alert latency with e-mail (n = 9 sent, 65 suppressed by cooldown); reliability 141/141 events, 0 failures
- [x] H1 baseline from 720 observed scheduled scans (expected 30 min vs median 4.8 s)
- [x] Exp. 7 × 10 with execution enabled, all VERIFIED (median 11.5 s event → verified); execution disabled again (verified)
- [x] STORAGE-002 refinements evaluated (R-a recommended, not applied); report figures and chapters updated
- [x] All test resources deleted (verified)
- [x] Cost (RQ4): USD 0.92 before credits over 53 days (≈ 0.53/month), net ≈ 0; `scripts/analyze_cost.py` → `experiments/results/billing/cost_summary.json`
- [ ] Exp. 6 stays computed (Owner to a real external user needs an invitation); SA-001 old-key case stays synthetic

## Phase 13: Documentation & thesis material
- [x] Brief section 45 docs: README (rewritten), architecture (updated diagrams, implemented controls), risk model, security rules, threat model, **research-methodology.md**, **limitations.md** (new)
- [x] Demonstration runbook `docs/demo.md` (brief section 55; the same flow verified 10× in Exp. 7)
- [x] Section 58 figures regenerated from results (`report/make_figures.py`), new: alert latency, detection quality (synthetic + real lab events)
- [x] Detection quality on real lab events: 143 / 143 events correct, TP 84, FP 0, FN 0 (`scripts/analyze_detection_quality.py`)
- [x] Section 60 cleanup: `destroy_lab.{ps1,sh}` list / remove experiment test resources by exact name patterns, then `terraform destroy`; documented item by item
- [x] Report: security chapter section, lab detection table, alert-latency figure, capacity text updated (72 pages)
- [ ] Report placeholders that only the authors can fill: names, roll numbers, sessions, supervisor, dates, dedication, acknowledgements, further literature
- [ ] Not observed: cost per service (Billing export grouped by project only) — needs an export grouped by service

## Final acceptance criteria (brief section 59)

| Criterion | Status | Evidence |
|---|---|---|
| High-priority IAM / storage / SA rules work on real lab events | met | IAM-001/002, SA-002, STORAGE-001/002 (Exp. 1–5, 143 events correct); IAM-004, NET-001 via the inventory scan (Phase 4/6) |
| GCP → Eventarc → Cloud Run → Pub/Sub → analyzer without manual steps | met | Phase 2/3 smoke tests; Phase 12: 141 published / 141 processed, 0 failures |
| Every finding: 0–100 score, severity, components, explanation | met | risk engine `ctx-1.0`; finding details page; `docs/risk-model.md` |
| Dashboard: findings, trends, identities, resources, event timeline | met | pages `/findings`, `/dashboard` (trend + recent events), `/identities`, `/resources`, `/events` |
| Critical / high findings generate configured alerts | met | real e-mail alerts, 9 sent / 65 suppressed by cooldown (Phase 12) |
| One controlled remediation works in the lab | met | Exp. 7: 10 / 10 VERIFIED, median 11.5 s event → verified |
| Unit, integration, security, experiment tests documented | met | `tests/README.md`, README "Tests" (349 backend incl. 51 security, 7 emulator, 24 frontend) |
| Measurable latency, accuracy, false positives, risk comparison, remediation time, cost | met | `experiments/results/`, `docs/research-methodology.md` §5 |
| A fresh developer can install, configure, test, deploy, generate events, view findings, run experiments, destroy | met | README sections 1–6; fresh clone installed and tested (Phase 13) |
