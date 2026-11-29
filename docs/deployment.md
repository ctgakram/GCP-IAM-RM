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
# 1. see what would be removed (read-only)
powershell -ExecutionPolicy Bypass -File scripts\destroy_lab.ps1 -ProjectId <project-id> -TestResourcesOnly
# 2. remove experiment test resources and all Terraform-managed infrastructure
powershell -ExecutionPolicy Bypass -File scripts\destroy_lab.ps1 -ProjectId <project-id> -IncludeTestResources
```

```bash
scripts/destroy_lab.sh <project-id> --test-resources-only
scripts/destroy_lab.sh <project-id> --include-test-resources
```

- **Safety check:** the script refuses to run unless `terraform.tfvars` targets the same
  project you name. Every deletion asks you to type `yes`.
- **Step 1, experiment test resources (outside Terraform).** These are found only by exact
  name patterns, so unrelated project resources cannot match:
  - buckets `secmon-remtest-*`, `secmon-exp3-*`, `secmon-exp5-*` and `*-secmon-public-test`;
  - the test service account `secmon-exp-sa`;
  - every project IAM binding of that service account.

  The experiment scripts already delete these at the end of each run. This step catches
  leftovers, for example after an interrupted run. Without `-IncludeTestResources` the
  resources are only listed.
- **Step 2, `terraform destroy`.** Removes everything in the lab state:

| Brief section 60 item | Removed by |
|---|---|
| Cloud Run services | Terraform (`deletion_protection = false`) |
| Eventarc triggers | Terraform |
| Pub/Sub topics / subscriptions | Terraform (events, dead letter, remediation requests, tap, inspection) |
| Firestore data | Terraform deletes the database (`deletion_policy = "DELETE"`), including all collections |
| BigQuery datasets | Terraform (`delete_contents_on_destroy = true`) |
| Test storage | step 1 (test buckets); the build staging bucket via Terraform (`force_destroy`) |
| Test IAM bindings | step 1 (`secmon-exp-sa`); platform bindings via Terraform |
| Test / platform service accounts | step 1 / Terraform (all `secmon-*` identities) |
| Artifact Registry artifacts | Terraform deletes the `secmon` repository with its images |
| Also | Cloud Scheduler jobs, alert secrets, Cloud Monitoring alert policy and channel, custom roles |

- **Left on purpose:** enabled APIs. They cost nothing, and disabling them can break other
  things in the project. Disable them by hand with `gcloud services disable` if you want.
- **Not touched:** anything the project had before or outside this work. That includes the
  provider defaults reported as findings (default firewall rules, the compute service
  account's Editor role) and the owner's own access.
- **Recreating later:** GCP keeps a deleted custom role's ID reserved for some time. If a
  re-apply fails on `secmonBucketMetadataReader` or `secmonBucketIamRemediator`, undelete the
  role (`gcloud iam roles undelete <role-id> --project <project-id>`) or import it into the
  state.

## Phase 2: ingestion service and event triggers

### Deploy

```powershell
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -ProjectId <project-id> -Services ingestion
terraform -chdir=terraform/environments/lab apply deploy.tfplan
```

```bash
scripts/deploy.sh <project-id> us-central1 ingestion     # APPLY=1 to apply automatically
```

`deploy.*`:
1. Builds the image with **Cloud Build** (no local Docker needed), running as
   `secmon-deployer`. The source is uploaded to `gs://<project>-secmon-build/source`, and
   uploads are deleted after 7 days.
2. Pins the image **by digest** in `terraform/environments/lab/images.auto.tfvars.json`
   (git-ignored).
3. Plans the Terraform change. Nothing is applied unless you pass `-Apply` (or `APPLY=1`).

The ingestion service and its triggers only exist once an ingestion image is pinned.
On a fresh clone, Terraform simply skips them.

### What gets created

| Kind | Resources |
|---|---|
| Cloud Run | `secmon-ingestion`: internal-only ingress, IAM authentication required, runs as `secmon-ingestion`, scales 0–3 instances, CPU only while handling requests |
| Eventarc (location `global`) | `secmon-project-iam`, `secmon-sa-create`, `secmon-sa-key-create`, `secmon-sa-iam`, `secmon-bucket-iam`, `secmon-bucket-update` (Cloud Audit Logs, filtered on service and method) |
| Pub/Sub | `security-events-tap`, a pull subscription with 1-day retention for checking and measuring the pipeline |
| Storage | `<project>-secmon-build`: build source staging; public access prevention enforced |

### Verify

1. Make a harmless IAM change in the **lab** project. For example, grant a test
   service account `roles/browser`, then remove it.
2. Within about 10 seconds, the ingestion service logs `event published`:

   ```powershell
   gcloud logging read 'resource.labels.service_name="secmon-ingestion" AND jsonPayload.message="event published"' --freshness=10m --limit=20
   ```

3. The normalized event is in the tap subscription. Pull without `--auto-ack` if you only
   want to look:

   ```powershell
   gcloud pubsub subscriptions pull security-events-tap --limit=5
   ```

The ingestion URL is **not** reachable from the internet. Requests from outside Google
Cloud get a 404, even with a valid token. That's expected: ingress is internal-only, and
only Eventarc in the same project can reach it.

### Known first-run issue

On the first deployment, all triggers failed with *"Permission denied while using the
Eventarc Service Agent"*. Enabling Eventarc creates its service agent, but the agent's
role takes a few minutes to propagate. Wait about 2 minutes and run
`terraform apply` again. Only the missing triggers will be created.

## Phase 3: analyzer and reliable delivery

### Deploy

```powershell
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -ProjectId <project-id> -Services analyzer
terraform -chdir=terraform/environments/lab apply deploy.tfplan
```

### What gets created

| Kind | Resources |
|---|---|
| Cloud Run | `secmon-analyzer`: internal-only ingress, runs as `secmon-analyzer`, invokable only by `secmon-push` |
| Pub/Sub | `security-events-analyzer`: push subscription with an OIDC token (`secmon-push`, audience = analyzer URL), retry backoff 10 s–300 s, dead-lettering after 5 attempts to `security-events-dead-letter` |
| Firestore | TTL policy on `processed_events.expire_at`. Dedup markers are deleted 30 days after processing. Creating the policy took about 6 minutes. |
| Service account | `secmon-push` |

### How delivery behaves

| Analyzer outcome | HTTP | Pub/Sub does |
|---|---|---|
| Processed / duplicate | 200 | Acknowledges the message |
| Same event being processed by another delivery | 409 | Redelivers later |
| Malformed message | 400 | Retries, then dead-letters after 5 attempts |
| Processing error (e.g. BigQuery unavailable) | 500 | Retries; dead-letters if it keeps failing |

### Verify

```powershell
# synthetic events, a duplicate, and a malformed message
backend\.venv\Scripts\python.exe scripts\generate_test_events.py --scenario all --publish --project <project-id>
backend\.venv\Scripts\python.exe scripts\generate_test_events.py --scenario editor_grant --duplicate --publish --project <project-id>
backend\.venv\Scripts\python.exe scripts\generate_test_events.py --invalid --publish --project <project-id>

# processed events (PowerShell 5.1: keep filter values free of double quotes)
gcloud logging read 'resource.labels.service_name=secmon-analyzer AND jsonPayload.message:processed' --freshness=10m --limit=20

# dead-lettered messages (appear after ~1-3 minutes of retries); omit --auto-ack to only look
gcloud pubsub subscriptions pull security-events-dead-letter-inspect --limit=5
```

To reprocess dead-lettered events (for example after an overload; processing is idempotent, so
an event that was in fact processed is only acknowledged as a duplicate), list them, then replay:

```powershell
backend\.venv\Scripts\python.exe scripts\replay_dead_letters.py --prefix <event-id-prefix>
backend\.venv\Scripts\python.exe scripts\replay_dead_letters.py --prefix <event-id-prefix> --yes
```

Stored events are in BigQuery: `SELECT * FROM security_monitor.events ORDER BY processed_at DESC`.

### Local integration tests (no GCP needed)

```powershell
.\scripts\run_integration_tests.ps1
```

This starts the Firestore and Pub/Sub emulators, then runs Pub/Sub push → analyzer
(over real HTTP) → Firestore, plus the dedup store tests, and stops the emulators.
It needs Java 21+ and the gcloud components `cloud-firestore-emulator`, `pubsub-emulator`
and `beta`. With the bundled-Python gcloud on Windows, install them non-interactively:

```powershell
$env:CLOUDSDK_PYTHON = (gcloud components copy-bundled-python)
gcloud components install cloud-firestore-emulator pubsub-emulator beta --quiet
```

## Phase 4: security rules and current-state scan

### Deploy

```powershell
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -ProjectId <project-id> -Services ingestion,analyzer
terraform -chdir=terraform/environments/lab apply deploy.tfplan
```

Phase 4 adds:
- 3 Eventarc triggers for firewall changes
  (`v1.compute.firewalls.insert|patch|update`)
- the analyzer custom role `secmonBucketMetadataReader`
- the `GCP_PROJECT_NUMBER` setting for both services
- a `matched_rules` column in BigQuery `events`

### Compute Engine API (opt-in)

Set `compute_api_enabled = true` in `feature_flags` (`terraform.tfvars`), then plan and apply.
**Enabling it makes Google create** a default VPC network whose firewall rules allow SSH (22)
and RDP (3389) from `0.0.0.0/0`, and a default compute service account that holds
`roles/editor`. These defaults produce no audit-log events. Find them with the current-state
scan below.

### Current-state scan (Cloud Asset Inventory)

```powershell
backend\.venv\Scripts\python.exe scripts\scan_current_state.py --project <project-id> --evaluate   # read-only, local
backend\.venv\Scripts\python.exe scripts\scan_current_state.py --project <project-id> --publish    # through the pipeline
```

Re-running on unchanged state is deduplicated by the analyzer. Scheduling the scan is a
later phase. For now, run it after enabling APIs and before experiments.

### Rule configuration

Edit `backend/config/*.yaml` (see [security-rules.md](security-rules.md)), then rebuild and
redeploy the analyzer.

### Verify

```powershell
# rule matches (PowerShell 5.1: quote-free filter)
gcloud logging read 'resource.labels.service_name=secmon-analyzer AND jsonPayload.message:matched' --freshness=30m --limit=20

# detection quality for a synthetic run
backend\.venv\Scripts\python.exe scripts\generate_test_events.py --scenario all --publish --project <project-id>
backend\.venv\Scripts\python.exe scripts\evaluate_detection.py --project <project-id> --since <publish time, RFC 3339>
```

## Phase 5: risk scoring

Deployed with the analyzer image (no new infrastructure). Every rule match is scored with the
baseline and the context-aware model. Both scores go to BigQuery `risk_history`. Model
configuration: `backend/config/risk_model.yaml` (see [risk-model.md](risk-model.md)).

## Phase 6: findings, lifecycle and scheduled scan

```powershell
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -ProjectId <project-id> -Services analyzer
terraform -chdir=terraform/environments/lab apply deploy.tfplan
```

Phase 6 adds:
- the Cloud Scheduler API
- the `secmon-scheduler` identity, with invoker rights on the analyzer only
- the scheduled job `secmon-inventory-scan` (hourly, `inventory_scan_schedule`)
- the `fw-delete` trigger
- analyzer request timeout 300 s and `INVENTORY_EPOCH`

| Store | Content |
|---|---|
| Firestore `findings` | one document per finding: status, history, scores, explanation, evidence, occurrences |
| Firestore `assets` | latest context per resource seen |
| BigQuery `findings_history` | one row per create / status change / score change |

**Lifecycle:**
- OPEN → RESOLVED happens automatically, when a binding is removed, a firewall is fixed or
  deleted, or a current-policy snapshot no longer contains the binding.
- A resolved finding observed again becomes REOPENED.
- Manual transitions (acknowledge, suppress) are added with the API in Phase 7.

### Run the scan now / force re-evaluation

```powershell
gcloud scheduler jobs run secmon-inventory-scan --location us-central1
```

Unchanged state is deduplicated across scans. To re-evaluate everything once (e.g. after rule
changes), bump `inventory_epoch` in `terraform.tfvars` and apply.

**First-use note:** right after the Cloud Scheduler API was enabled, manual runs executed
about 4 minutes late. Later runs are immediate.

### Inspect findings

```powershell
gcloud logging read 'resource.labels.service_name=secmon-analyzer AND jsonPayload.message:finding' --freshness=1h --limit=20
```

Or open Firestore → `findings` in the console. Synthetic findings carry `synthetic: true`.

## Phase 7: API and dashboard

### Run locally (current way to use the dashboard)

```powershell
.\scripts\start_local.ps1              # real lab data (needs: gcloud auth application-default login)
.\scripts\start_local.ps1 -Data demo   # offline synthetic demo data, no GCP access
```

Open http://localhost:3000. The API docs are at http://localhost:8000/api/docs.

- **Local mode:** the API runs with `AUTH_MODE=local` as `LOCAL_USER_EMAIL` (default: the lab
  owner, an admin in `access.yaml`).
- **Lab data:** the API reads Firestore and BigQuery with your own Application Default
  Credentials, so nothing new is deployed.

### Demo data

```powershell
backend\.venv\Scripts\python.exe scripts\seed_demo_data.py                         # preview
backend\.venv\Scripts\python.exe scripts\seed_demo_data.py --publish --project <id> # into the lab, via Pub/Sub
```

The demo set is produced by the real rules and model: 3 critical, 5 high and 8 medium
findings. LOW is not reachable with ctx-1.0, and that is reported rather than fabricated.

### Cloud deployment behind IAP (Phase 7b: needs a manual prerequisite)

Planned design:
- **Dashboard:** Cloud Run service `secmon-dashboard`, with IAP enabled
  (`iap_enabled = true`). Users need `roles/iap.httpsResourceAccessor`. The IAP service agent
  needs `roles/run.invoker`.
- **API:** Cloud Run service `secmon-api`, internal-only. Only the dashboard identity may
  invoke it.
- **Identity:** the dashboard calls the API with its own ID token (`API_AUDIENCE`) and forwards
  the user's IAP JWT. The API verifies it with `IAP_AUDIENCE` and applies `access.yaml`.

**Deploy (done 2026-10-11):**

```powershell
gcloud beta services identity create --service=iap.googleapis.com --project <project-id>   # once
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -ProjectId <project-id> -Services api,dashboard
terraform -chdir=terraform/environments/lab apply deploy.tfplan
terraform -chdir=terraform/environments/lab output dashboard_url
```

This creates:
- `secmon-api`: IAM-protected, ingress ALL, only `secmon-dashboard` may invoke it.
  `AUTH_MODE=iap`, `IAP_AUDIENCE` = the dashboard.
- `secmon-dashboard`: `iap_enabled = true`, only the IAP service agent may invoke it.
- `roles/iap.httpsResourceAccessor` for every account in `dashboard_users`.

The API uses ingress ALL because Cloud Run → Cloud Run calls over `run.app` URLs don't count
as internal traffic. It stays protected by IAM (verified: anonymous 403; a valid Google token
without an IAP identity gets 401 from the application).

**One-time manual step: OAuth consent for IAP.** The project has no organization, so IAP needs
an OAuth client. When it's configured from the console, IAP creates the client automatically
and no secret has to be handled. Until this is done the dashboard URL returns **502**.

1. Console → **Cloud Run** → `secmon-dashboard` → **Security** tab.
2. Under Identity-Aware Proxy, click **Edit policy**, then **Configure** in IAP.
3. Set up the consent screen:
   - App name e.g. "SecMon Dashboard"
   - Your email as user support email and developer contact
   - Audience: **External**
4. Choose **Auto generate credentials** (the alternative is to enter your own client ID and
   secret).
5. Google Auth Platform → **Audience** → **Test users**: add every account in
   `dashboard_users`. While the app is in "Testing", only test users can sign in.
6. Open `dashboard_url` and sign in with one of those accounts.

Console menu names change over time. If these differ, follow "Configure IAP for Cloud Run →
custom OAuth client" in the Cloud Run documentation.

**What actually worked in this lab (2026-10-19).** The console "auto generate" flow did not
attach a client, so a custom client was used:
1. Google Auth Platform → Clients → Create client → **Web application**.
2. Authorized redirect URI:
   `https://iap.googleapis.com/v1/oauth/clientIds/<CLIENT_ID>:handleRedirect`.
   Copy the full client ID; a one-character typo here breaks sign-in.
3. Download the client JSON.
4. Attach it to the dashboard service without the secret appearing anywhere. The secret goes
   into a temporary YAML file that is deleted right after:
   ```
   access_settings:
     oauth_settings:
       client_id: "<CLIENT_ID>"
       client_secret: "<SECRET>"
   ```
   `gcloud iap settings set iap_settings.yaml --project <id> --resource-type=cloud-run --service=secmon-dashboard --region=us-central1`
5. Verify: an anonymous request gets `302` to `accounts.google.com`. IAP stores only
   `clientSecretSha256`.
6. Delete the downloaded JSON afterwards.

The OAuth client and IAP settings are **not** managed by Terraform. Re-creating the dashboard
service requires repeating step 4.

## Phase 8: alerting

### What is deployed

| Piece | Purpose |
|---|---|
| Alert Manager (in the analyzer) | Applies `backend/config/alerting.yaml`. CRITICAL/HIGH: immediate. MEDIUM: daily digest. LOW: dashboard only. Cooldown 6 h per finding; one message per event; max 20/h per channel |
| Secret Manager `secmon-alert-slack-webhook`, `secmon-alert-smtp-password` | Channel secrets. **Created empty**; only the analyzer can read them |
| Cloud Scheduler `secmon-alert-digest` | `POST /alerts/digest` daily at 08:00 Asia/Dhaka |
| Firestore `alerts`, `alert_claims`, `alert_cooldown`, `alert_rate`, `alert_digest` | Alert records and storm-prevention state |
| BigQuery `alert_history` | Every outcome (SENT / LOGGED / QUEUED / SUPPRESSED / FAILED) with `event_time` and `sent_at`, for alert latency |

With no channel enabled, alerts go to the **log channel**: recorded and timed, not delivered.

### Enable Slack

1. In Slack: create an app → **Incoming Webhooks** → add a webhook for the channel → copy the
   URL (`https://hooks.slack.com/services/...`).
2. Store it as a secret version. Paste the URL when prompted; it never goes into a file or the
   repository:
   ```powershell
   Read-Host "Slack webhook URL" | gcloud secrets versions add secmon-alert-slack-webhook --data-file=- --project <project-id>
   ```
3. In `terraform.tfvars`:
   ```hcl
   alerting = {
     slack_enabled = true
   }
   ```
4. `terraform -chdir=terraform/environments/lab plan -out=a.tfplan`, then `apply a.tfplan`.

### Enable email (SMTP)

For Gmail, create an **app password** (Google Account → Security → 2-Step Verification → App
passwords) and use `smtp.gmail.com`, port 587.

```powershell
.\scripts\set_alert_secret.ps1 -Channel email -ProjectId <project-id>   # hidden prompt, no trailing newline
```

```hcl
alerting = {
  email_enabled = true
  smtp_host     = "smtp.gmail.com"
  smtp_port     = 587
  smtp_username = "you@gmail.com"
  email_from    = "you@gmail.com"
  email_to      = "akram.haider@brac.net,eshkul.next@gmail.com"
}
```

Enable a channel only **after** its secret has a version: Cloud Run refuses to start a revision
that references a secret with no versions.

To check delivery without a real finding, `POST /alerts/test` on the analyzer sends one message
labelled as a test through every configured channel. The analyzer has internal ingress, so call it
from Cloud Scheduler (OIDC as `secmon-scheduler`): create a one-off job, `gcloud scheduler jobs run`
it, then delete it. The analyzer log shows `test alert {'email': 'SENT'}` on success.

### Verify

```powershell
gcloud logging read 'resource.labels.service_name=secmon-analyzer AND jsonPayload.message:alert' --freshness=1h --limit=10
gcloud scheduler jobs run secmon-alert-digest --location us-central1   # send the digest now
```

In the dashboard, a finding's page shows its alerts, and Analytics shows "event → alert sent".

## Phase 9: controlled remediation

### What is deployed

- Cloud Run `secmon-remediation` (internal ingress, identity `secmon-remediation`), fed by the
  push subscription `remediation-requests-remediation` (OIDC as `secmon-push`, dead letter
  after 5 attempts to `remediation-requests-dead-letter`).
- Custom role `secmonBucketIamRemediator`, granted to `secmon-remediation` only, with an IAM
  condition limiting it to buckets named `secmon-remtest-*`.
- Policy: `backend/config/remediation.yaml` (rule allowlist, score ≥ 50, live label
  `secmon-remediation=allowed`, approval always required).

Build and deploy: `.\scripts\deploy.ps1 -ProjectId <project-id> -Services analyzer,remediation,api`.

### Execution switch

Execution is **off** by default. With it off, an approved remediation is recorded as
`BLOCKED` and nothing is changed. To execute approved remediations, set both flags in
`terraform.tfvars`, plan, and apply:

```hcl
feature_flags = {
  remediation_enabled = true
  dry_run             = false
  ...
}
```

Switch it back (`false` / `true`) when you're done.

### Run Experiment 7

The local API must run against the lab (`.\scripts\start_local.ps1`):

```powershell
backend\.venv\Scripts\python.exe scripts\experiment_remediation.py --project <project-id> --expect dry-run
# with execution switched on:
backend\.venv\Scripts\python.exe scripts\experiment_remediation.py --project <project-id> --expect execute
```

The script creates a labelled `secmon-remtest-*` bucket and makes it public. It waits for the
dry run, approves through the API and waits for the outcome. Then it cleans up and writes a
JSON result to `experiments/results/<date>-phase9-remediation/`.

## Phase 11: security hardening

### What changes

| Component | Change |
|---|---|
| Analyzer | max instances 3 → 10; `POST /dead-letters/replay` (enabled by `DEAD_LETTER_REPLAY_ENABLED`) |
| Pub/Sub | `security-events-analyzer` retry backoff 10–600 s (was 300 s) |
| Cloud Scheduler | `secmon-dead-letter-replay`, every 30 min (`dead_letter_replay_schedule`; empty disables) |
| Cloud Monitoring | e-mail channel per address in `alerting.email_to`; alert policy "SecMon: messages dead-lettered" (both push subscriptions) |
| API / dashboard images | rate limits, security headers, CSRF guard |

### Deploy

```powershell
.\scripts\deploy.ps1 -ProjectId mcs-capstone-511004 -Services analyzer,api,dashboard
# review the plan, then
.\scripts\deploy.ps1 -ProjectId mcs-capstone-511004 -Services analyzer,api,dashboard -Apply
```

### Dead-lettered messages

1. The alert e-mail arrives within about 5 minutes of the first dead-lettered message.
2. Every 30 minutes the analyzer replays valid dead-lettered events (attribute
   `replay_count`, at most 3). Look for `dead-letter replay` in the analyzer logs.
3. What is left (invalid messages, replay limit reached) stays in
   `security-events-dead-letter-inspect` for 7 days. List it, fix the cause, then replay by
   hand (`--max-replays` higher to retry a message that reached the limit):

```powershell
backend\.venv\Scripts\python.exe scripts\replay_dead_letters.py --prefix ""
backend\.venv\Scripts\python.exe scripts\replay_dead_letters.py --prefix "" --max-replays 10 --yes
```

Remediation requests (`remediation-requests-dead-letter-inspect`) are never replayed
automatically.

### Verify

```powershell
gcloud scheduler jobs run secmon-dead-letter-replay --location us-central1
gcloud logging read "resource.labels.service_name=secmon-analyzer AND jsonPayload.message:dead-letter" --limit 5
gcloud alpha monitoring policies list --filter "displayName:dead-lettered"
```

## Later phases

- Phase 10: testing and benchmark framework.
