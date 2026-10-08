# Operational datastore: findings, assets, risk scores, alerts, remediation records,
# processed event IDs (deduplication).
#
# Lab settings: delete protection off and deletion_policy = "DELETE" so that
# `terraform destroy` removes the database. The provider defaults to "ABANDON",
# which would silently leave the database and its data behind.

resource "google_firestore_database" "this" {
  project                 = var.project_id
  name                    = var.database_name
  location_id             = var.location
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_DISABLED"
  deletion_policy         = "DELETE"
}

# TTL policies: Firestore deletes documents once the timestamp in the field has passed,
# which keeps bookkeeping collections (e.g. dedup markers) bounded at no extra cost.
# index_config {} disables single-field indexes on the TTL field, which are not needed.
resource "google_firestore_field" "ttl" {
  for_each = var.ttl_fields

  project    = var.project_id
  database   = google_firestore_database.this.name
  collection = each.key
  field      = each.value

  ttl_config {}
  index_config {}
}
