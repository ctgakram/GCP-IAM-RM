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
| | | `roles/iam.securityReviewer` | project | Read IAM policies and service-account key metadata. This is read-only and has **no** permission to change IAM. *Approximation:* broader than strictly needed; Phase 4 will check whether a custom role with just the required `get/list` permissions is practical. |
| | | `roles/bigquery.dataEditor` | dataset `security_monitor` only | Append to the history tables. Streaming inserts need no job permission. |
| `secmon-api` | API Cloud Run service | `roles/datastore.user` | project | Read findings; write remediation approvals and finding status changes. |
| | | `roles/bigquery.dataViewer` | dataset `security_monitor` only | Read history for trends and analytics. |
| | | `roles/bigquery.jobUser` | project | Run the analytics queries. A query job is a project-level resource, so this cannot be scoped lower. |
| `secmon-remediation` | Remediation Cloud Run service | `roles/datastore.user` | project | Write remediation records. Its narrow **write** permissions for the allowlisted actions are added in Phase 9 and go **only** to this identity. |
| `secmon-deployer` | Image builds and deployment | `roles/artifactregistry.writer` | repository `secmon` only | Push images. Cloud Run deploy permissions are added in Phase 2. |
| `secmon-eventarc` | Eventarc triggers | `roles/eventarc.eventReceiver` | project | Required for an Eventarc trigger's identity to receive events. `roles/run.invoker` on the ingestion service only is added in Phase 2. |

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
| 2 | `roles/run.invoker` on ingestion for `secmon-eventarc`; Cloud Run deploy roles and `roles/iam.serviceAccountUser` on the runtime accounts for `secmon-deployer` |
| 3 | Push-subscription identity with `roles/run.invoker` on the analyzer; Pub/Sub service agent publisher/subscriber grants for dead-lettering |
| 4 | Review `roles/iam.securityReviewer` against the rules' actual needs; add bucket-metadata read access if required for public-access-prevention checks |
| 8 | `roles/secretmanager.secretAccessor` on the Slack/email secrets only |
| 9 | Narrow write permissions for the allowlisted remediation actions, for `secmon-remediation` only |
