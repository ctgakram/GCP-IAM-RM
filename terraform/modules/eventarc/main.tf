# Cloud Audit Logs triggers that deliver selected IAM/configuration changes to the
# ingestion service.
#
# - Event type google.cloud.audit.log.v1.written, filtered on serviceName + methodName
#   (one trigger per method; Eventarc matches exact values).
# - Location "global": matches audit events from every region, which covers both
#   location-less resources (projects, IAM) and regional ones (buckets). The Cloud Run
#   destination stays in var.region.
# - Admin Activity audit logs are always on, so no audit-log configuration is needed.
#   Triggers can take up to two minutes to become active after creation.

resource "google_eventarc_trigger" "audit" {
  for_each = var.audit_log_methods

  project         = var.project_id
  name            = "${var.name_prefix}-${each.key}"
  location        = "global"
  service_account = var.trigger_service_account_email
  labels          = var.labels

  matching_criteria {
    attribute = "type"
    value     = "google.cloud.audit.log.v1.written"
  }

  matching_criteria {
    attribute = "serviceName"
    value     = each.value.service_name
  }

  matching_criteria {
    attribute = "methodName"
    value     = each.value.method_name
  }

  destination {
    cloud_run_service {
      service = var.destination_service
      region  = var.destination_region
      path    = "/"
    }
  }
}
