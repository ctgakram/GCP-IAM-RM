# Enables the Google Cloud APIs the platform uses.
#
# deletion_policy = "ABANDON": `terraform destroy` leaves the APIs enabled. Disabling
# APIs on destroy can break unrelated resources and is slow to undo; enabled APIs on
# their own cost nothing.

resource "google_project_service" "this" {
  for_each = toset(var.services)

  project         = var.project_id
  service         = each.value
  deletion_policy = "ABANDON"
}
