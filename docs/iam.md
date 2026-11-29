# Platform IAM: identities and permissions

The platform never uses the project **Owner** role, never creates service-account
keys, and grants each component only what it needs (brief section 28). Roles are
granted at **resource level** where GCP supports it, and at project level only
when no narrower scope exists.

Source of truth: `terraform/modules/iam` (project-level roles) plus the
`*_members` inputs of the `pubsub`, `bigquery` and `artifact-registry` modules
(resource-level roles).

## Service accounts

Account IDs are `<name_prefix>-<component>`, with `secmon` as the default prefix.

| Account | Used by | Phase 1 roles | Scope | Why |
|---|---|---|---|---|
| `secmon-ingestion` | Ingestion Cloud Run service | `roles/pubsub.publisher` | topic `security-events` only | Publish normalized events. Nothing else. |
| `secmon-analyzer` | Analyzer Cloud Run service | `roles/datastore.user` | project | Read/write findings, assets and dedup records in Firestore. Firestore has no per-collection IAM. |
| | | `roles/cloudasset.viewer` | project | Read current IAM policies and resource metadata from Cloud Asset Inventory for context enrichment. |
| | | `roles/iam.securityReviewer` | project | Read IAM policies and service-account key metadata. This is read-only and has **no** permission to change IAM. *Approximation:* broader than strictly needed. Replacing it with a custom role holding only the required `get/list` permissions is still open (threat model T6). |
| | | `roles/bigquery.dataEditor` | dataset `security_monitor` only | Append to the history tables. Streaming inserts need no job permission. |
| | | custom `secmonBucketMetadataReader` (`storage.buckets.get`, `storage.buckets.getIamPolicy`) | project | Context enrichment: bucket labels, public access prevention and IAM policy, for the STORAGE-001/002 effective-exposure checks. No access to objects. |
| `secmon-api` | API Cloud Run service | `roles/datastore.user` | project | Read findings; write remediation approvals and finding status changes. |
| | | `roles/bigquery.dataViewer` | dataset `security_monitor` only | Read history for trends and analytics. |
| | | `roles/bigquery.jobUser` | project | Run the analytics queries. A query job is a project-level resource, so this cannot be scoped lower. |
| `secmon-remediation` | Remediation Cloud Run service | `roles/datastore.user` | project | Read findings, write remediation records and finding status (REMEDIATION_PENDING / REMEDIATED). |
| `secmon-remediation` | | custom `secmonBucketIamRemediator` (`storage.buckets.get`, `getIamPolicy`, `setIamPolicy`) | project, **IAM condition** `resource.name.startsWith("projects/_/buckets/secmon-remtest-")` | The platform's only write permission: remove a public member from a remediation test bucket. No object access. |
| `secmon-remediation` | | `roles/bigquery.dataEditor` | dataset `security_monitor` | Append `remediation_history`. |
| `secmon-analyzer` | | `roles/pubsub.publisher` | topic `security-events` only | Phase 11 (D83): the scheduled dead-letter replay republishes valid dead-lettered events. The analyzer can already write findings directly, so this adds no capability over the data it controls. |
| `secmon-analyzer` | | `roles/pubsub.subscriber` | subscription `security-events-dead-letter-inspect` only | Pull and acknowledge dead-lettered events for the replay. |
| `secmon-analyzer`, `secmon-api` | | `roles/pubsub.publisher` | topic `remediation-requests` | Send a remediation ID (proposal / approval). The message carries no action. |
| `secmon-push` | | `roles/run.invoker` | service `secmon-remediation` | Push subscription `remediation-requests-remediation` (OIDC). |
| `secmon-deployer` | Identity of Cloud Build builds | `roles/artifactregistry.writer` | repository `secmon` only | Push built images. |
| | | `roles/storage.objectViewer` | bucket `<project>-secmon-build` only | Read the uploaded build source. |
| | | `roles/logging.logWriter` | project | Write build logs. Builds use `CLOUD_LOGGING_ONLY`, which is required for user-specified build identities. Log writing has no narrower scope. |
| `secmon-eventarc` | Eventarc triggers | `roles/eventarc.eventReceiver` | project | Required for an Eventarc trigger's identity to receive events. |
| | | `roles/run.invoker` | service `secmon-ingestion` only | Deliver events to the ingestion service. This is the **only** identity allowed to call it. |

| `secmon-scheduler` | Cloud Scheduler job `secmon-inventory-scan` | `roles/run.invoker` | service `secmon-analyzer` only | Call `POST /scan` hourly. No other roles. The scan runs as the analyzer identity, which uses its existing `roles/cloudasset.viewer`. |
| `secmon-push` | Identity in Pub/Sub's push OIDC token | `roles/run.invoker` | service `secmon-analyzer` only | Deliver events to the analyzer. This is the **only** identity allowed to call it. No other roles. |
| Pub/Sub service agent (Google-managed) | Dead-lettering | `roles/pubsub.publisher` | topic `security-events-dead-letter` only | Move undeliverable messages to the dead-letter topic (required by Pub/Sub). |
| | | `roles/pubsub.subscriber` | subscription `security-events-analyzer` only | Acknowledge dead-lettered messages on the source subscription (required by Pub/Sub). |

**Who deploys Cloud Run?** Terraform does, run by the human operator. The deployer
account only builds and pushes images, so it holds no Cloud Run or
`iam.serviceAccountUser` permissions.

**Google-managed service agents.** Enabling Eventarc and Pub/Sub creates
`service-<project-number>@gcp-sa-eventarc` and `@gcp-sa-pubsub` agents with their
`*.serviceAgent` roles. Google manages these accounts; the project doesn't. On first use the
Eventarc agent's role took about 2 minutes to propagate, and trigger creation failed
until it had (see `deployment.md`).

## Rules this design enforces

- **No IAM write access outside remediation.** Only `secmon-remediation` will ever hold
  permissions that can change IAM or resources. The analyzer can only read.
- **No keys.** Cloud Run services run as their service account through the metadata
  server. Nothing in the repository or in a `.env` file contains a credential.
- **No Owner or Editor.** No service account receives a basic role.
- **Human access.** The person running Terraform needs Owner (or equivalent) on the
  **lab project only**, to enable APIs and create the identities above. That is a
  bootstrap privilege of the operator. The application does not use it.

## Changes planned in later phases

| Phase | Change |
|---|---|
| 2 | **Done.** `roles/run.invoker` on ingestion for `secmon-eventarc`; build permissions for `secmon-deployer` (see table) |
| 3 | **Done.** `secmon-push` with `roles/run.invoker` on the analyzer; Pub/Sub service agent publisher/subscriber grants for dead-lettering |
| 4 | **Done:** bucket-metadata custom role. **Still open:** narrowing `roles/iam.securityReviewer`. The analyzer doesn't call IAM APIs yet; the inventory scan runs with the operator's credentials. Revisit when the scan is scheduled under a service identity (Phase 6/10). |
| 4 (side effect) | Enabling Compute Engine made Google grant `roles/editor` to `<number>-compute@developer.gserviceaccount.com`. The platform reports it (IAM-002). Removing it is left to the project owner, or to Phase 9 remediation. |
| 6 | **Done.** `secmon-scheduler` with `roles/run.invoker` on the analyzer. Note: Cloud Run IAM is per service, not per path, so `secmon-push` could also call `/scan` and `secmon-scheduler` could call `/`. Both are internal identities and both endpoints are idempotent, so this is accepted. Path-level checks could be added in Phase 11. |
| 8 | `roles/secretmanager.secretAccessor` on the Slack/email secrets only |
| 9 | Done: conditional `secmonBucketIamRemediator` for `secmon-remediation` only (see table above) |
| 11 | `secmon-analyzer`: publisher on `security-events`, subscriber on `security-events-dead-letter-inspect` (dead-letter replay, D83); `secmon-scheduler` also calls `POST /dead-letters/replay`. Reviewed: live project policy matches Terraform; broad non-platform roles listed in `docs/threat-model.md` section 4 |
