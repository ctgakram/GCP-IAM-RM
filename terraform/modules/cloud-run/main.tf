# One Cloud Run (v2) service. Called once per platform service from the environment.
#
# Security defaults: requests must be IAM-authenticated (no allUsers invoker), and
# ingress is internal-only unless overridden. Eventarc and Pub/Sub push from the same
# project are allowed through internal ingress (Cloud Run ingress documentation).
# Cost defaults: scale to zero, CPU allocated only while handling requests.

resource "google_cloud_run_v2_service" "this" {
  project             = var.project_id
  name                = var.name
  location            = var.region
  ingress             = var.ingress
  labels              = var.labels
  deletion_protection = false
  # Identity-Aware Proxy directly on the service (no load balancer). Users then need
  # roles/iap.httpsResourceAccessor; the IAP service agent needs run.invoker.
  iap_enabled = var.iap_enabled

  template {
    service_account                  = var.service_account_email
    timeout                          = "${var.request_timeout_seconds}s"
    max_instance_request_concurrency = var.concurrency
    labels                           = var.labels

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    containers {
      image = var.image

      resources {
        limits = {
          cpu    = var.cpu
          memory = var.memory
        }
        cpu_idle = true
      }

      dynamic "env" {
        for_each = var.env
        content {
          name  = env.key
          value = env.value
        }
      }

      # Secrets are referenced from Secret Manager, never stored in Terraform state or code.
      dynamic "env" {
        for_each = var.secret_env
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = env.value.secret
              version = env.value.version
            }
          }
        }
      }
    }
  }
}

resource "google_cloud_run_v2_service_iam_member" "invokers" {
  for_each = var.invoker_members

  project  = var.project_id
  location = google_cloud_run_v2_service.this.location
  name     = google_cloud_run_v2_service.this.name
  role     = "roles/run.invoker"
  member   = each.value
}
