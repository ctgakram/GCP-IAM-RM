# Source staging bucket for Cloud Build. Builds run as the deployer service account,
# which may only read this bucket. Objects are deleted after a few days.

resource "google_storage_bucket" "staging" {
  project                     = var.project_id
  name                        = var.bucket_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  labels                      = var.labels

  lifecycle_rule {
    condition {
      age = var.retention_days
    }
    action {
      type = "Delete"
    }
  }
}

resource "google_storage_bucket_iam_member" "readers" {
  for_each = var.reader_members

  bucket = google_storage_bucket.staging.name
  role   = "roles/storage.objectViewer"
  member = each.value
}
