# GCP Cloud Security Monitor

**A Context-Aware Risk Scoring Framework for Real-Time Detection and Controlled Automated
Remediation of GCP IAM Misconfigurations.** Master of Cyber Security capstone project.

> **Status: complete (Phases 0–13).** Deployed and evaluated in a dedicated lab project.
> Remediation execution is **off** by default. What is implemented and verified:
> [docs/development-checklist.md](docs/development-checklist.md). Every design decision:
> [docs/decisions.md](docs/decisions.md).

## Overview

A lightweight, GCP-native monitoring platform for a **dedicated lab project**. It:

1. detects selected high-impact IAM and configuration changes in near real time (Cloud Audit
   Logs → Eventarc → Cloud Run → Pub/Sub), plus an hourly Cloud Asset Inventory scan for
   changes that produce no audit log;
2. evaluates them with 10 security rules: Owner/Editor grants, broad scope, external
   principals, service-account keys, public and sensitive buckets, open firewalls;
3. scores every finding on a **context-aware 0–100 risk scale**, compares it with a static
   baseline, and explains the score;
4. shows findings on a dashboard and sends e-mail/Slack alerts;
5. can run **one predefined, allowlisted** remediation (remove a public member from a test
   bucket). It always does a dry run first, needs admin approval, and is switched off by
   default.

It is a focused research prototype, **not** a replacement for Security Command Center or a
CSPM platform ([docs/limitations.md](docs/limitations.md)).

## Research problem

> Can a lightweight event-driven GCP security monitoring platform detect selected
> IAM/configuration risks in near real time and improve risk prioritization through
> context-aware scoring, while keeping implementation and operational overhead manageable?

| Question | Headline result (lab, observed) |
|---|---|
| **RQ1** detection latency | 74 real misconfigurations: median 4.76 s, p95 12.16 s, event → finding. Hourly scan baseline: ≈ 30 min expected. 143 of 143 lab events classified correctly (FP 0, FN 0) |
| **RQ2** context-aware scoring (primary contribution) | More differentiated than the static baseline; the same public-bucket grant scores 10 points higher on a production bucket than on a development one. Weight sensitivity keeps the ranking |
| **RQ3** controlled remediation | 10 runs, all VERIFIED; event → verified secure state median 11.5 s |
| **RQ4** cost | USD 0.92 before credits over 53 days (≈ USD 0.53/month); net ≈ 0 after credits |

Method and evidence: [docs/research-methodology.md](docs/research-methodology.md). Every
number above is regenerated from `experiments/results/`. Full discussion: the report
(`report/output/MCS_Project_Report.docx`).

## Architecture

```mermaid
flowchart LR
    A["IAM / resource change"] --> B["Cloud Audit Logs"] --> C["Eventarc"]
    C --> D["Ingestion<br/>(Cloud Run)"] --> E[("Pub/Sub")] --> F["Analyzer<br/>rules + risk"]
    S["Cloud Scheduler<br/>hourly inventory scan"] --> F
    E -. dead letter .-> Q[("DLQ")] -. replay / alert .-> E
    F --> G[("Firestore")]
    F --> H[("BigQuery")]
    F --> I["E-mail / Slack"]
    F -->|"proposal (ID only)"| J["Remediation<br/>(policy + admin approval)"]
    G --> K["API"] --> L["Dashboard<br/>(behind IAP)"]
```

Details: [architecture](docs/architecture.md) · [threat model](docs/threat-model.md) ·
[IAM](docs/iam.md).

## Technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI, Pydantic v2 |
| Frontend | Next.js 15 (App Router), TypeScript, React 19, Tailwind CSS, Recharts |
| Event pipeline | Cloud Audit Logs, Eventarc, Cloud Run, Pub/Sub, Cloud Asset Inventory, Cloud Scheduler |
| Storage | Firestore (current state), BigQuery (history / analytics) |
| Security | IAP, Secret Manager, one service account per function, Cloud Monitoring alerting |
| Infrastructure | Terraform, Cloud Build, Artifact Registry |
| Local dev | Docker Compose with the Pub/Sub and Firestore emulators (optional) |

## Repository layout

```
backend/              Python services and shared libraries
  ingestion/          Eventarc receiver: validate, normalize, publish
  analyzer/           Pub/Sub push consumer: dedup, rules, risk, findings, scan, replay
  api/                dashboard REST API (IAP auth, roles, rate limits)
  remediation/        policy-controlled remediation service
  rules/ risk/ services/ findings/ alerting/ models/ ...   shared libraries
  config/             rules, risk model, asset classification, identities, access, policies
  tests/              unit, integration (emulators) and security tests
frontend/             Next.js dashboard
terraform/            environments/lab + modules (apis, iam, pubsub, eventarc, cloud-run,
                      firestore, bigquery, logging, artifact-registry, build, monitoring)
scripts/              setup, deploy, destroy, events, experiments, analysis (scripts/README.md)
experiments/          results/ (measured data, one folder per run), figures/
report/               report generator (build_report.py, make_figures.py) and output
docs/                 documentation (list below)
tests/                index of the system-level test suites
```

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.12+ | backend, scripts |
| Node.js | 22+ LTS (tested with 24) | frontend |
| Terraform | 1.6+ | infrastructure |
| Google Cloud CLI (`gcloud`) | current | GCP setup, deployment, experiments |
| git | current | version control |
| Java 21 (portable JRE is enough) | optional | Firestore / Pub/Sub emulators for integration tests |

Windows: `winget install Python.Python.3.12 OpenJS.NodeJS.LTS Hashicorp.Terraform
Google.CloudSDK Git.Git`. Without admin rights, use the portable Node.js .zip.

## 1. Install and test locally (no GCP needed)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest                                   # unit + security tests (emulator tests skip)

cd ..\frontend
npm install
npm test                                 # run from a path with an upper-case drive letter (D:\...)
npm run typecheck
```

Integration tests with the emulators: `.\scripts\run_integration_tests.ps1`.

## 2. See the dashboard without GCP

```powershell
.\scripts\start_local.ps1 -Data demo     # API :8000 + dashboard http://localhost:3000
```

This loads a built-in synthetic dataset (3 critical, 5 high and 8 medium findings,
remediation records), clearly marked as synthetic.

## 3. Configure and deploy to a GCP lab project

Use a **dedicated lab project only**. Step by step, including what each phase creates:
[docs/deployment.md](docs/deployment.md).

```powershell
gcloud auth login
gcloud auth application-default login
copy terraform\environments\lab\terraform.tfvars.example terraform\environments\lab\terraform.tfvars   # edit it
powershell -ExecutionPolicy Bypass -File scripts\setup_gcp.ps1 -ProjectId <project-id> -Region us-central1
terraform -chdir=terraform/environments/lab apply lab.tfplan
.\scripts\deploy.ps1 -ProjectId <project-id> -Services ingestion,analyzer,api,dashboard,remediation   # review the plan
.\scripts\deploy.ps1 -ProjectId <project-id> -Services ingestion,analyzer,api,dashboard,remediation -Apply
```

Configuration lives in `terraform.tfvars` (git-ignored; see the `.example`) and
`backend/config/*.yaml`. Alert secrets go to Secret Manager (`scripts/set_alert_secret.ps1`),
never into files.

## 4. Generate events and view findings

```powershell
# synthetic events (source=SYNTHETIC; never alerted, never remediated)
backend\.venv\Scripts\python.exe scripts\generate_test_events.py --scenario all --publish --project <project-id>
# demo findings through the real pipeline
backend\.venv\Scripts\python.exe scripts\seed_demo_data.py --publish --project <project-id>
# view: dashboard against the lab data (local API with your ADC)
.\scripts\start_local.ps1
```

A real change, for example a public test bucket, appears as a finding within seconds. For the
full end-to-end demonstration, including the alert and remediation, see
[docs/demo.md](docs/demo.md).

## 5. Run the experiments

| What | Command | Results |
|---|---|---|
| Exp. 1–5 (real changes, reverted) | `scripts/experiment_detection.py --project <id> exp1 --runs 20` | `experiments/results/<date>-phase12-experiments/` |
| Exp. 7 (remediation) | `scripts/experiment_remediation.py --project <id> --expect execute` | same |
| Analysis | `scripts/analyze_phase12.py`, `scripts/analyze_detection_quality.py` | CSV / JSON |
| Risk model (local) | `scripts/compare_scoring.py` | `…-phase5-scoring/` |
| Throughput | `scripts/benchmark_local.py`, `scripts/benchmark_lab.py` → `scripts/analyze_phase10.py` | `…-phase10-benchmark/` |
| Cost | `scripts/analyze_cost.py` | `experiments/results/billing/` |
| Figures / report | `report\.venv\Scripts\python.exe report\make_figures.py` / `build_report.py` | `experiments/figures/`, `report/output/` |

Every real IAM change needs the project owner's approval; the scripts revert their changes.
Details: [docs/research-methodology.md](docs/research-methodology.md).

## 6. Destroy the lab

```powershell
powershell -ExecutionPolicy Bypass -File scripts\destroy_lab.ps1 -ProjectId <project-id> -TestResourcesOnly     # list
powershell -ExecutionPolicy Bypass -File scripts\destroy_lab.ps1 -ProjectId <project-id> -IncludeTestResources  # remove
```

This removes experiment test resources, found by exact name patterns only, and everything in
the Terraform state. Every step asks for confirmation. What is removed:
[docs/deployment.md](docs/deployment.md#destroying-the-lab).

## Safety defaults

```
REMEDIATION_ENABLED=false
DRY_RUN=true
```

Remediation executes only when both are changed **and** the finding passes all of the
following:

- the remediation policy;
- the allowlist and the live bucket label;
- an admin's approval.

An IAM condition limits the only write permission to `secmon-remtest-*` buckets. Never commit
credentials: `.env`, `*.tfvars`, Terraform state and plans are git-ignored.

## Tests

| Suite | Location | Command |
|---|---|---|
| Backend unit | `backend/tests/unit` | `cd backend; pytest` |
| Security (brief §41, threat model) | `backend/tests/security` | included in `pytest` |
| Integration (emulators) | `backend/tests/integration` | `.\scripts\run_integration_tests.ps1` |
| Frontend unit (incl. CSRF guard) | `frontend/lib/*.test.ts` | `cd frontend; npm test` |
| Lab / experiment / performance | scripts above | see [tests/README.md](tests/README.md) |

## Documentation

| Document | Content |
|---|---|
| [architecture.md](docs/architecture.md) | diagrams, event flow, components, trust boundaries, data flow |
| [risk-model.md](docs/risk-model.md) | scoring model, variables, weights, assumptions, examples |
| [security-rules.md](docs/security-rules.md) | the 10 rules and their CIS / NIST mappings |
| [threat-model.md](docs/threat-model.md) | threats to the platform itself, controls, tests, residual risks |
| [research-methodology.md](docs/research-methodology.md) | RQs, hypotheses, variables, datasets, metrics, reproduction |
| [limitations.md](docs/limitations.md) | what the project does not show |
| [demo.md](docs/demo.md) | end-to-end demonstration runbook (viva) |
| [video-demo-script.md](docs/video-demo-script.md) | scene-by-scene script for a recorded video of the application, plus a 2-minute version |
| [presentation-study-guide.md](docs/presentation-study-guide.md) | slide-by-slide guide to the exam board presentation, with likely questions |
| [deployment.md](docs/deployment.md) | setup, deployment per phase, operations, destroy |
| [iam.md](docs/iam.md) | every service identity and role, with reasons |
| [api.md](docs/api.md) | REST API, auth, headers, rate limits |
| [decisions.md](docs/decisions.md) | decision log (D1–D91) |
| [development-checklist.md](docs/development-checklist.md) | phase-by-phase status |

## Licence

MIT (see [LICENSE](LICENSE)). Change it if your university requires otherwise.
