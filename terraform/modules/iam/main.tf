# Dedicated least-privilege identities for the platform (brief section 28).
#
# Only PROJECT-level roles are granted here, and only where no narrower
# resource-level grant exists. Resource-level grants (Pub/Sub topic, BigQuery
# dataset, Artifact Registry repository) live in the module that owns the resource.
# Every role is justified in docs/iam.md. No service-account keys are ever created.

locals {
  service_accounts = {
    ingestion = {
      display_name = "SecMon ingestion"
      description  = "Receives Eventarc audit-log events and publishes normalized events to Pub/Sub."
    }
    analyzer = {
      display_name = "SecMon analyzer"
      description  = "Runs rules and risk scoring; read-only access to IAM/asset state."
    }
    api = {
      display_name = "SecMon API"
      description  = "Serves the dashboard API; reads findings and records remediation approvals."
    }
    remediation = {
      display_name = "SecMon remediation"
      description  = "Executes predefined, allowlisted remediation actions (bucket IAM on secmon-remtest-* only)."
    }
    deployer = {
      display_name = "SecMon deployer"
      description  = "Identity of Cloud Build builds: reads build sources, pushes images, writes build logs."
    }
    eventarc = {
      display_name = "SecMon Eventarc trigger"
      description  = "Identity of the Eventarc triggers that deliver audit-log events to ingestion."
    }
    push = {
      display_name = "SecMon Pub/Sub push"
      description  = "Identity in the OIDC token Pub/Sub attaches when pushing events to the analyzer."
    }
    scheduler = {
      display_name = "SecMon scheduler"
      description  = "Identity Cloud Scheduler uses to call the analyzer's inventory scan endpoint."
    }
    dashboard = {
      display_name = "SecMon dashboard"
      description  = "Runtime identity of the Next.js dashboard; may only invoke the API service."
    }
  }

  project_roles = {
    analyzer-firestore    = { sa = "analyzer", role = "roles/datastore.user" }
    analyzer-asset-viewer = { sa = "analyzer", role = "roles/cloudasset.viewer" }
    analyzer-iam-reviewer = { sa = "analyzer", role = "roles/iam.securityReviewer" }
    api-firestore         = { sa = "api", role = "roles/datastore.user" }
    api-bq-jobs           = { sa = "api", role = "roles/bigquery.jobUser" }
    remediation-firestore = { sa = "remediation", role = "roles/datastore.user" }
    eventarc-receiver     = { sa = "eventarc", role = "roles/eventarc.eventReceiver" }
    deployer-build-logs   = { sa = "deployer", role = "roles/logging.logWriter" }
  }
}

resource "google_service_account" "this" {
  for_each = local.service_accounts

  project      = var.project_id
  account_id   = "${var.name_prefix}-${each.key}"
  display_name = each.value.display_name
  description  = each.value.description
}

resource "google_project_iam_member" "this" {
  for_each = local.project_roles

  project = var.project_id
  role    = each.value.role
  member  = google_service_account.this[each.value.sa].member
}

# Context enrichment needs each bucket's labels, public access prevention setting and IAM
# policy (STORAGE-001/002 effective-exposure checks). No predefined role grants exactly these
# two read permissions without object access, so a custom role keeps the analyzer read-only.
resource "google_project_iam_custom_role" "bucket_metadata_reader" {
  project     = var.project_id
  role_id     = "secmonBucketMetadataReader"
  title       = "SecMon bucket metadata reader"
  description = "Read bucket configuration and IAM policy; no access to objects."
  permissions = ["storage.buckets.get", "storage.buckets.getIamPolicy"]
}

resource "google_project_iam_member" "analyzer_bucket_metadata" {
  project = var.project_id
  role    = google_project_iam_custom_role.bucket_metadata_reader.id
  member  = google_service_account.this["analyzer"].member
}

# Phase 9: the ONLY write permission of the platform. The remediation identity may read and
# replace the IAM policy of buckets whose name starts with var.remediation_bucket_prefix and
# of no other bucket (IAM condition), mirroring allowed_resource_patterns in
# backend/config/remediation.yaml. No other service holds setIamPolicy.
resource "google_project_iam_custom_role" "bucket_iam_remediator" {
  project     = var.project_id
  role_id     = "secmonBucketIamRemediator"
  title       = "SecMon bucket IAM remediator"
  description = "Read bucket configuration and read/replace the bucket IAM policy; no object access."
  permissions = ["storage.buckets.get", "storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy"]
}

resource "google_project_iam_member" "remediation_bucket_iam" {
  project = var.project_id
  role    = google_project_iam_custom_role.bucket_iam_remediator.id
  member  = google_service_account.this["remediation"].member

  condition {
    title       = "remediation-test-buckets-only"
    description = "Only deliberately created remediation test buckets."
    expression  = "resource.type == \"storage.googleapis.com/Bucket\" && resource.name.startsWith(\"projects/_/buckets/${var.remediation_bucket_prefix}\")"
  }
}
