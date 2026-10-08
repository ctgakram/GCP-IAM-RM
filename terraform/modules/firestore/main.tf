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
