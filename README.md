# GCP Cloud Security Monitor

**A Context-Aware Risk Scoring Framework for Real-Time Detection and Controlled Automated
Remediation of GCP IAM Misconfigurations.** Master of Cyber Security capstone project.

> **Status: Phase 6 complete. Detected misconfigurations are persistent findings with a
> lifecycle (open → resolved → reopened, automatically from real changes), both risk scores
> and an explanation; an hourly current-state scan runs automatically.** See [docs/development-checklist.md](docs/development-checklist.md)
> for what is implemented and verified.

## Overview

A lightweight, GCP-native monitoring platform for a **dedicated lab project**. It:

1. detects selected high-impact IAM and configuration changes in near real time
   (Cloud Audit Logs → Eventarc → Cloud Run → Pub/Sub);
2. evaluates them with a small set of security rules (Owner/Editor grants, broad scope,
   external principals, service-account keys, public buckets, selected exposure);
3. scores every finding on a **context-aware 0–100 risk scale** and explains the score;
4. shows findings on a dashboard and sends email/Slack alerts;
5. can run **predefined, allowlisted** remediation, which is dry-run and disabled by default.

It is a focused research prototype. It is **not** a replacement for Security Command
Center or a full CSPM platform.

## Research problem

> Can a lightweight event-driven GCP security monitoring platform detect selected
> IAM/configuration risks in near real time and improve risk prioritization through
> context-aware scoring, while keeping implementation and operational overhead manageable?

- **RQ1:** Detection latency of the event-driven architecture for selected misconfigurations.
- **RQ2:** Does contextual scoring differentiate similar violations on assets with different context?
- **RQ3:** Can controlled automated remediation reduce response latency?
- **RQ4:** What does the architecture cost under laboratory workloads?

The primary contribution is the **context-aware risk scoring model**, compared against
a static rule-severity baseline.

## Architecture

```mermaid
flowchart LR
    A["IAM / resource change"] --> B["Cloud Audit Logs"] --> C["Eventarc"]
    C --> D["Ingestion<br/>(Cloud Run)"] --> E[("Pub/Sub")] --> F["Analyzer<br/>rules + risk"]
    F --> G[("Firestore")]
    F --> H[("BigQuery")]
    F --> I["Email / Slack"]
    F --> J["Remediation<br/>(policy-controlled)"]
    G --> K["API"] --> L["Dashboard"]
```

Details: [docs/architecture.md](docs/architecture.md).

## Technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI, Pydantic v2 |
| Frontend | Next.js (App Router), TypeScript, React, Tailwind CSS, Recharts |
| Event pipeline | Cloud Audit Logs, Eventarc, Cloud Run, Pub/Sub, Cloud Asset Inventory |
| Storage | Firestore (current state), BigQuery (history/analytics) |
| Infrastructure | Terraform, Artifact Registry |
| Local dev | Docker Compose with the Pub/Sub and Firestore emulators |

## Repository layout

```
backend/        Python services (ingestion, analyzer, api, remediation) + shared libraries
  common/       config, structured logging, app factory
  models/       NormalizedSecurityEvent, Finding, RiskComponents, ResourceContext
  rules/        SecurityRule interface (+ rules from Phase 4)
  risk/         severity bands (+ scoring models from Phase 5)
  tests/        backend unit tests
frontend/       Next.js dashboard
terraform/      environments/lab + modules (apis, iam, pubsub, eventarc, cloud-run, ...)
scripts/        setup / deploy / destroy / synthetic events / experiments
tests/          integration, performance and scenario suites
docs/           architecture, plan, checklist, decisions (+ more docs per phase)
experiments/    datasets, measured results, notebooks, figures
```

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.12+ | backend |
| Node.js | 22+ LTS (tested with 24) | frontend |
| Terraform | 1.6+ | infrastructure |
| Google Cloud CLI (`gcloud`) | current | GCP setup/deploy (Phase 1+) |
| Docker Desktop | current | optional local stack |
| git | current | version control |

Windows install (winget):

```powershell
winget install Python.Python.3.12
winget install OpenJS.NodeJS.LTS   # needs admin; without admin use the portable .zip from nodejs.org
winget install Hashicorp.Terraform
winget install Google.CloudSDK
winget install Git.Git
```

## Local setup

```powershell
# Backend
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest                                   # unit tests
uvicorn api.main:app --reload --port 8000  # http://localhost:8000/api/docs

# Frontend (new terminal)
cd frontend
npm install
npm run dev                              # http://localhost:3000 (hot reload)
npm test
npm run typecheck
npm run build; npm start                 # production build, http://localhost:3000

# Terraform (syntax check only, no GCP access needed)
cd terraform/environments/lab
terraform init -backend=false
terraform validate
```

Optional full local stack: `docker compose up --build` from the repository root.

## GCP setup and deployment

Use a **dedicated lab project only**. Step-by-step instructions, including what gets
created and how to destroy it, are in [docs/deployment.md](docs/deployment.md). In short:

```powershell
gcloud auth login
gcloud auth application-default login
powershell -ExecutionPolicy Bypass -File scripts\setup_gcp.ps1 -ProjectId <project-id> -Region us-central1
terraform -chdir=terraform/environments/lab apply lab.tfplan
```

The service identities and their permissions are documented in [docs/iam.md](docs/iam.md).

## Safety defaults

```
REMEDIATION_ENABLED=false
DRY_RUN=true
```

Remediation can only execute when both are changed **and** the finding passes the
remediation policy and allowlist. Never commit credentials. `.env` and `*.tfvars` are
git-ignored.

## Tests

| Suite | Location | Command |
|---|---|---|
| Backend unit | `backend/tests/unit` | `cd backend; pytest` |
| Frontend unit | `frontend/lib/*.test.ts` | `cd frontend; npm test` |
| Integration (emulators) | `backend/tests/integration` | `.\scripts\run_integration_tests.ps1` |
| Performance / scenarios | `tests/` | added in Phases 10, 12 |

## Documentation

- [Architecture](docs/architecture.md)
- [Implementation plan](docs/implementation-plan.md)
- [Development checklist](docs/development-checklist.md)
- [Decision log](docs/decisions.md)
- [Security rules and framework mappings](docs/security-rules.md)
- [Risk model](docs/risk-model.md)
- [Deployment](docs/deployment.md)
- [IAM](docs/iam.md)

## Licence

MIT (see [LICENSE](LICENSE)). Placeholder; change it if your university requires otherwise.
