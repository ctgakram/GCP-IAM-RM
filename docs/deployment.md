# Deployment (lab)

Everything here targets a **dedicated lab project**. Never run it against a project
that contains real workloads.

## Prerequisites (one-time, manual)

These cannot be automated by the repository and must be done by a person:

1. **A dedicated GCP project with billing linked.** Recommended: a budget alert under
   Billing → Budgets & alerts.
2. **Owner (or equivalent) on that project** for the person running Terraform.
3. **Tools:** Google Cloud CLI, Terraform >= 1.6 (tested with 1.16.5), git.
4. **Sign in** (each command opens a browser window):

   ```powershell
   gcloud auth login
   gcloud auth application-default login
   ```

   The second command creates *Application Default Credentials*, which Terraform uses.
   They are stored in your user profile, never in the repository.

## Phase 1: foundation infrastructure

### 1. Bootstrap and plan

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_gcp.ps1 -ProjectId <project-id> -Region us-central1
```

Linux / macOS / Cloud Shell:

```bash
scripts/setup_gcp.sh <project-id> us-central1
```

The script:
- checks login, project state and billing;
- enables `serviceusage` and `cloudresourcemanager`, which Terraform needs before it can
  manage other APIs;
- sets the ADC quota project;
- writes `terraform/environments/lab/terraform.tfvars` if it doesn't exist;
- runs `terraform init` and `terraform plan -out=lab.tfplan`.

**It changes no infrastructure.**

### 2. Review and apply

```powershell
terraform -chdir=terraform/environments/lab show lab.tfplan   # optional: review again
terraform -chdir=terraform/environments/lab apply lab.tfplan
```

### 3. What gets created

| Kind | Resources |
|---|---|
| APIs | serviceusage, cloudresourcemanager, iam, logging, pubsub, firestore, bigquery, cloudasset, artifactregistry, cloudbuild, run, eventarc, storage |
| Service accounts | `secmon-ingestion`, `-analyzer`, `-api`, `-remediation`, `-deployer`, `-eventarc` and their roles (see [iam.md](iam.md)) |
| Pub/Sub | topic `security-events`, topic `security-events-dead-letter`, pull subscription `security-events-dead-letter-inspect` (7-day retention) |
| Firestore | `(default)` database, Native mode, in the chosen region |
| BigQuery | dataset `security_monitor`; tables `events`, `findings_history`, `risk_history`, `remediation_history`, `alert_history` (day-partitioned, 90-day partition expiry) |
| Artifact Registry | Docker repository `secmon` (keeps the 5 newest images and deletes images older than 30 days) |

Every resource that supports labels carries `app=gcp-security-monitor`,
`environment=lab` and `managed_by=terraform`.

### 4. Verify

```powershell
terraform -chdir=terraform/environments/lab output
gcloud iam service-accounts list --filter="email~^secmon-"
gcloud pubsub topics list --filter="labels.app=gcp-security-monitor"
gcloud firestore databases list
bq ls --project_id=<project-id> security_monitor
gcloud artifacts repositories list --location=us-central1
```

## Terraform state

State is stored **locally** in `terraform/environments/lab/terraform.tfstate`, which is
git-ignored. If both team members need to run Terraform, move it to a GCS backend
(see the comment in `versions.tf`) so you don't end up with two diverging copies.

## Destroying the lab

```powershell
powershell -ExecutionPolicy Bypass -File scripts\destroy_lab.ps1 -ProjectId <project-id>
```

```bash
scripts/destroy_lab.sh <project-id>
```

- **Safety check:** the script refuses to run unless `terraform.tfvars` targets the same
  project you name.
- **Before deleting:** it lists every resource in the Terraform state, and Terraform asks
  you to type `yes`.
- **What is removed:** only resources in this Terraform state. That covers the service
  accounts and their role bindings, the Pub/Sub topics and subscriptions, the Firestore
  database **and its data**, the BigQuery dataset **and its tables**, and the Artifact
  Registry repository **and its images**.
- **What is left on purpose:** enabled APIs. They cost nothing, and disabling them can
  break other things in the project. Disable them manually if you want with
  `gcloud services disable`.
- **Not covered:** anything created outside Terraform, such as test bindings made by hand
  during experiments. Later phases add a cleanup step for test resources.

## Later phases

- Phase 2: building images with Cloud Build, Cloud Run services, Eventarc triggers and `deploy.sh`.
- Phase 3: the analyzer's push subscription with retry and dead-letter policy.
