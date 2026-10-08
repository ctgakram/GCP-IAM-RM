# Historical analytics store used for research measurements.
#
# Every table is DAY-partitioned on its main timestamp, and partitions expire after
# var.partition_expiration_days, so lab storage stays bounded (brief sections 20-21).
# Schemas live in ./schemas and may gain NULLABLE columns in later phases.

locals {
  tables = {
    events = {
      partition_field = "event_time"
      description     = "Normalized security events received by the ingestion service."
    }
    findings_history = {
      partition_field = "recorded_at"
      description     = "Append-only snapshots of findings on every create/status change."
    }
    risk_history = {
      partition_field = "scored_at"
      description     = "Every risk calculation (baseline and context-aware) with components and weights."
    }
    remediation_history = {
      partition_field = "requested_at"
      description     = "Remediation requests, dry runs and executions with before/after state."
    }
    alert_history = {
      partition_field = "created_at"
      description     = "Alerts generated and their delivery outcome per channel."
    }
  }
}

resource "google_bigquery_dataset" "this" {
  project                    = var.project_id
  dataset_id                 = var.dataset_id
  location                   = var.location
  description                = "History and research measurements for the GCP security monitor (lab)."
  labels                     = var.labels
  delete_contents_on_destroy = true
}

resource "google_bigquery_table" "this" {
  for_each = local.tables

  project             = var.project_id
  dataset_id          = google_bigquery_dataset.this.dataset_id
  table_id            = each.key
  description         = each.value.description
  labels              = var.labels
  schema              = file("${path.module}/schemas/${each.key}.json")
  deletion_protection = false

  time_partitioning {
    type          = "DAY"
    field         = each.value.partition_field
    expiration_ms = var.partition_expiration_days * 24 * 60 * 60 * 1000
  }
}

resource "google_bigquery_dataset_iam_member" "editors" {
  for_each = var.editor_members

  project    = var.project_id
  dataset_id = google_bigquery_dataset.this.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = each.value
}

resource "google_bigquery_dataset_iam_member" "viewers" {
  for_each = var.viewer_members

  project    = var.project_id
  dataset_id = google_bigquery_dataset.this.dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = each.value
}
