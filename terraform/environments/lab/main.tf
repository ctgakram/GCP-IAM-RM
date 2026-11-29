provider "google" {
  project = var.project_id
  region  = var.region

  # Bill API quota to the lab project when Terraform runs with user (ADC) credentials.
  user_project_override = true
  billing_project       = var.project_id
}

locals {
  # Every resource that supports labels carries these, so lab resources are easy to
  # identify and are never confused with anything else in the project.
  common_labels = {
    app         = "gcp-security-monitor"
    environment = var.environment
    managed_by  = "terraform"
  }

  required_apis = [
    "serviceusage.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "logging.googleapis.com",
    "pubsub.googleapis.com",
    "firestore.googleapis.com",
    "bigquery.googleapis.com",
    "cloudasset.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com", # builds images in Phase 2 (no local Docker required)
    "run.googleapis.com",
    "eventarc.googleapis.com",
    "storage.googleapis.com",
    "cloudscheduler.googleapis.com", # Phase 6: scheduled current-state scan
    "iap.googleapis.com",            # Phase 7b: Identity-Aware Proxy for the dashboard
    "secretmanager.googleapis.com",  # Phase 8: alert channel secrets
    "monitoring.googleapis.com",     # Phase 11: dead-letter alert policy
  ]

  # Compute Engine is enabled separately (feature_flags.compute_api_enabled), so that the
  # monitoring pipeline and its firewall triggers exist *before* the API's defaults (default
  # network with open SSH/RDP rules; default service account with Editor) are created.
  enabled_apis = concat(
    local.required_apis,
    var.feature_flags.compute_api_enabled ? ["compute.googleapis.com"] : [],
  )
}

module "apis" {
  source     = "../../modules/apis"
  project_id = var.project_id
  services   = local.enabled_apis
}

module "iam" {
  source      = "../../modules/iam"
  project_id  = var.project_id
  name_prefix = var.name_prefix

  depends_on = [module.apis]
}

module "artifact_registry" {
  source        = "../../modules/artifact-registry"
  project_id    = var.project_id
  region        = var.region
  repository_id = var.artifact_repository_id
  labels        = local.common_labels
  writer_members = {
    deployer = module.iam.members["deployer"]
  }

  depends_on = [module.apis]
}

module "pubsub" {
  source                  = "../../modules/pubsub"
  project_id              = var.project_id
  topic_name              = var.pubsub_topic_name
  dead_letter_topic_name  = "${var.pubsub_topic_name}-dead-letter"
  create_tap_subscription = true
  project_number          = data.google_project.this.number
  labels                  = local.common_labels
  publisher_members = {
    ingestion = module.iam.members["ingestion"]
    analyzer  = module.iam.members["analyzer"] # Phase 11: scheduled dead-letter replay (D83)
  }
  dead_letter_subscriber_members = {
    analyzer = module.iam.members["analyzer"]
  }

  # Phase 3: push to the analyzer once it is deployed.
  create_push_subscription   = local.analyzer_image != null
  push_endpoint              = local.analyzer_image != null ? "${module.analyzer_service[0].uri}/" : null
  push_audience              = local.analyzer_image != null ? module.analyzer_service[0].uri : null
  push_service_account_email = module.iam.emails["push"]
  max_delivery_attempts      = var.pubsub_max_delivery_attempts
  retry_maximum_backoff      = var.pubsub_retry_maximum_backoff

  depends_on = [module.apis]
}

data "google_project" "this" {
  project_id = var.project_id
}

module "firestore" {
  source     = "../../modules/firestore"
  project_id = var.project_id
  location   = var.firestore_location != null ? var.firestore_location : var.region
  ttl_fields = {
    processed_events = "expire_at" # analyzer dedup markers (PROCESSED_EVENT_TTL_DAYS)
  }

  depends_on = [module.apis]
}

module "bigquery" {
  source                    = "../../modules/bigquery"
  project_id                = var.project_id
  location                  = var.region
  dataset_id                = var.dataset_name
  partition_expiration_days = var.bigquery_partition_expiration_days
  labels                    = local.common_labels
  editor_members = {
    analyzer    = module.iam.members["analyzer"]
    remediation = module.iam.members["remediation"] # remediation_history
  }
  viewer_members = {
    api = module.iam.members["api"]
  }

  depends_on = [module.apis]
}

# ---------------------------------------------------------------------------
# Phase 2: build pipeline, ingestion service, Eventarc triggers
# ---------------------------------------------------------------------------

module "build" {
  source      = "../../modules/build"
  project_id  = var.project_id
  region      = var.region
  bucket_name = "${var.project_id}-secmon-build"
  labels      = local.common_labels
  reader_members = {
    deployer = module.iam.members["deployer"]
  }

  depends_on = [module.apis]
}

locals {
  # Images are written to images.auto.tfvars.json by scripts/deploy.*; a service is
  # only created once its image exists.
  ingestion_image = lookup(var.images, "ingestion", null)
  analyzer_image  = lookup(var.images, "analyzer", null)

  service_env = {
    APP_ENV             = "lab"
    GCP_PROJECT_ID      = var.project_id
    GCP_PROJECT_NUMBER  = data.google_project.this.number
    GCP_REGION          = var.region
    PUBSUB_TOPIC        = var.pubsub_topic_name
    BIGQUERY_DATASET    = var.dataset_name
    FIRESTORE_DATABASE  = module.firestore.database_name
    LOG_LEVEL           = "INFO"
    REMEDIATION_ENABLED = tostring(var.feature_flags.remediation_enabled)
    DRY_RUN             = tostring(var.feature_flags.dry_run)
  }

  # Admin Activity methods delivered to ingestion. Names marked "observed" were seen in
  # this project's real audit logs; the others follow the services' documented naming
  # and are confirmed by the Phase 2 verification test.
  audit_log_methods = {
    project-iam   = { service_name = "cloudresourcemanager.googleapis.com", method_name = "SetIamPolicy" }            # observed
    sa-create     = { service_name = "iam.googleapis.com", method_name = "google.iam.admin.v1.CreateServiceAccount" } # observed
    sa-key-create = { service_name = "iam.googleapis.com", method_name = "google.iam.admin.v1.CreateServiceAccountKey" }
    sa-iam        = { service_name = "iam.googleapis.com", method_name = "google.iam.admin.v1.SetIAMPolicy" }
    bucket-iam    = { service_name = "storage.googleapis.com", method_name = "storage.setIamPermissions" }
    bucket-update = { service_name = "storage.googleapis.com", method_name = "storage.buckets.update" }
    # Phase 4 (NET-001): VPC firewall rule changes (Compute Engine audit-log method format).
    fw-insert = { service_name = "compute.googleapis.com", method_name = "v1.compute.firewalls.insert" }
    fw-patch  = { service_name = "compute.googleapis.com", method_name = "v1.compute.firewalls.patch" }
    fw-update = { service_name = "compute.googleapis.com", method_name = "v1.compute.firewalls.update" }
    # Phase 6: deleting a firewall rule resolves its NET-001 finding.
    fw-delete = { service_name = "compute.googleapis.com", method_name = "v1.compute.firewalls.delete" }
  }
}

module "ingestion_service" {
  source = "../../modules/cloud-run"
  count  = local.ingestion_image == null ? 0 : 1

  project_id            = var.project_id
  region                = var.region
  name                  = var.service_names.ingestion
  image                 = local.ingestion_image
  service_account_email = module.iam.emails["ingestion"]
  env                   = local.service_env
  labels                = local.common_labels
  invoker_members = {
    eventarc = module.iam.members["eventarc"]
  }
}

module "eventarc" {
  source = "../../modules/eventarc"
  count  = local.ingestion_image == null || !var.feature_flags.eventarc_enabled ? 0 : 1

  project_id                    = var.project_id
  audit_log_methods             = local.audit_log_methods
  trigger_service_account_email = module.iam.emails["eventarc"]
  destination_service           = module.ingestion_service[0].name
  destination_region            = var.region
  labels                        = local.common_labels

  # The trigger identity must be able to invoke the service before events arrive.
  depends_on = [module.ingestion_service]
}

# ---------------------------------------------------------------------------
# Phase 3: analyzer (Pub/Sub push subscriber)
# ---------------------------------------------------------------------------

module "analyzer_service" {
  source = "../../modules/cloud-run"
  count  = local.analyzer_image == null ? 0 : 1

  project_id            = var.project_id
  region                = var.region
  name                  = var.service_names.analyzer
  image                 = local.analyzer_image
  service_account_email = module.iam.emails["analyzer"]
  env = merge(local.service_env, local.alert_env, {
    INVENTORY_EPOCH                 = var.inventory_epoch
    DEAD_LETTER_REPLAY_ENABLED      = tostring(var.dead_letter_replay_schedule != "")
    PUBSUB_DEAD_LETTER_SUBSCRIPTION = module.pubsub.dead_letter_subscription_name
  })
  secret_env              = local.alert_secret_env
  labels                  = local.common_labels
  request_timeout_seconds = 300                        # the inventory scan processes all snapshots in one request
  max_instances           = var.analyzer_max_instances # Phase 11 (D83): was 3
  invoker_members = {
    push      = module.iam.members["push"]
    scheduler = module.iam.members["scheduler"]
  }
}

# Phase 6: hourly current-state scan (closes the audit-log blind spot, see D37).
resource "google_cloud_scheduler_job" "inventory_scan" {
  count = local.analyzer_image == null ? 0 : 1

  project          = var.project_id
  region           = var.region
  name             = "secmon-inventory-scan"
  description      = "Cloud Asset Inventory current-state scan through the analyzer."
  schedule         = var.inventory_scan_schedule
  time_zone        = "Etc/UTC"
  attempt_deadline = "320s"

  http_target {
    uri         = "${module.analyzer_service[0].uri}/scan"
    http_method = "POST"
    oidc_token {
      service_account_email = module.iam.emails["scheduler"]
      audience              = module.analyzer_service[0].uri
    }
  }

  retry_config {
    retry_count = 1
  }

  depends_on = [module.apis]
}

# Phase 11 (D83): replay valid dead-lettered events (at most 3 times each), and alert the
# operator whenever anything is dead-lettered (Cloud Monitoring, independent of the analyzer).
resource "google_cloud_scheduler_job" "dead_letter_replay" {
  count = local.analyzer_image == null || var.dead_letter_replay_schedule == "" ? 0 : 1

  project          = var.project_id
  region           = var.region
  name             = "secmon-dead-letter-replay"
  description      = "Replays valid dead-lettered events into security-events (D83)."
  schedule         = var.dead_letter_replay_schedule
  time_zone        = "Etc/UTC"
  attempt_deadline = "320s"

  http_target {
    uri         = "${module.analyzer_service[0].uri}/dead-letters/replay"
    http_method = "POST"
    oidc_token {
      service_account_email = module.iam.emails["scheduler"]
      audience              = module.analyzer_service[0].uri
    }
  }

  retry_config {
    retry_count = 0 # the next scheduled run retries
  }

  depends_on = [module.apis]
}

module "monitoring" {
  source = "../../modules/monitoring"

  project_id          = var.project_id
  notification_emails = [for e in split(",", var.alerting.email_to) : trimspace(e) if trimspace(e) != ""]
  dead_letter_source_subscriptions = compact([
    module.pubsub.push_subscription_name,
    module.remediation_pubsub.push_subscription_name,
  ])
  labels = local.common_labels

  depends_on = [module.apis]
}

# ---------------------------------------------------------------------------
# Phase 7b: dashboard (behind IAP) and API
#
#   browser --IAP (Google login, roles/iap.httpsResourceAccessor)--> dashboard
#   dashboard --ID token (secmon-dashboard) + forwarded IAP JWT--> API
#   API: verifies the IAP JWT (audience = dashboard) and applies access.yaml roles
#
# The API uses ingress ALL because Cloud Run -> Cloud Run calls over run.app URLs are not
# "internal" traffic; it is still IAM-protected (only secmon-dashboard may invoke it).
# ---------------------------------------------------------------------------

locals {
  api_image       = lookup(var.images, "api", null)
  dashboard_image = lookup(var.images, "dashboard", null)
  web_enabled     = local.api_image != null && local.dashboard_image != null
  iap_audience    = "/projects/${data.google_project.this.number}/locations/${var.region}/services/${var.service_names.dashboard}"
}

module "api_service" {
  source = "../../modules/cloud-run"
  count  = local.web_enabled ? 1 : 0

  project_id            = var.project_id
  region                = var.region
  name                  = var.service_names.api
  image                 = local.api_image
  service_account_email = module.iam.emails["api"]
  ingress               = "INGRESS_TRAFFIC_ALL"
  env = merge(local.service_env, {
    AUTH_MODE    = "iap"
    IAP_AUDIENCE = local.iap_audience
  })
  labels = local.common_labels
  invoker_members = {
    dashboard = module.iam.members["dashboard"]
  }
}

module "dashboard_service" {
  source = "../../modules/cloud-run"
  count  = local.web_enabled ? 1 : 0

  project_id            = var.project_id
  region                = var.region
  name                  = var.service_names.dashboard
  image                 = local.dashboard_image
  service_account_email = module.iam.emails["dashboard"]
  ingress               = "INGRESS_TRAFFIC_ALL"
  iap_enabled           = true
  env = {
    API_BASE_URL = module.api_service[0].uri
    API_AUDIENCE = module.api_service[0].uri
  }
  labels = local.common_labels
  invoker_members = {
    # IAP forwards authenticated users' requests as its service agent.
    iap = "serviceAccount:service-${data.google_project.this.number}@gcp-sa-iap.iam.gserviceaccount.com"
  }

  depends_on = [module.apis]
}

# Who may pass IAP. Roles inside the application come from backend/config/access.yaml.
resource "google_iap_web_cloud_run_service_iam_member" "dashboard_users" {
  for_each = local.web_enabled ? toset(var.dashboard_users) : toset([])

  project                = var.project_id
  location               = var.region
  cloud_run_service_name = module.dashboard_service[0].name
  role                   = "roles/iap.httpsResourceAccessor"
  member                 = "user:${each.value}"
}

# ---------------------------------------------------------------------------
# Phase 8: alerting
#
# Secret containers are always created; their VALUES are added by the project owner with
#   gcloud secrets versions add <secret> --data-file=-
# and a channel is only wired into the analyzer when it is enabled in var.alerting
# (Cloud Run refuses to start with a reference to a secret that has no version).
# With no channel enabled the analyzer uses the log channel.
# ---------------------------------------------------------------------------

locals {
  alert_secrets = {
    slack_webhook = "secmon-alert-slack-webhook"
    smtp_password = "secmon-alert-smtp-password"
  }

  alert_env = merge(
    {
      DASHBOARD_URL           = var.alerting.dashboard_url
      ALERT_INCLUDE_SYNTHETIC = tostring(var.alerting.include_synthetic)
    },
    var.alerting.email_enabled ? {
      ALERT_SMTP_HOST     = var.alerting.smtp_host
      ALERT_SMTP_PORT     = tostring(var.alerting.smtp_port)
      ALERT_SMTP_USERNAME = var.alerting.smtp_username
      ALERT_EMAIL_FROM    = var.alerting.email_from
      ALERT_EMAIL_TO      = var.alerting.email_to
    } : {},
  )

  alert_secret_env = merge(
    var.alerting.slack_enabled ? {
      ALERT_SLACK_WEBHOOK_URL = { secret = local.alert_secrets.slack_webhook, version = "latest" }
    } : {},
    var.alerting.email_enabled ? {
      ALERT_SMTP_PASSWORD = { secret = local.alert_secrets.smtp_password, version = "latest" }
    } : {},
  )
}

resource "google_secret_manager_secret" "alerting" {
  for_each = local.alert_secrets

  project             = var.project_id
  secret_id           = each.value
  labels              = local.common_labels
  deletion_protection = false

  replication {
    auto {}
  }

  depends_on = [module.apis]
}

# Only the analyzer (which sends alerts) may read the channel secrets.
resource "google_secret_manager_secret_iam_member" "analyzer_alerting" {
  for_each = local.alert_secrets

  project   = var.project_id
  secret_id = google_secret_manager_secret.alerting[each.key].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = module.iam.members["analyzer"]
}

# Daily digest of MEDIUM findings (brief: "Medium -> optional digest").
resource "google_cloud_scheduler_job" "alert_digest" {
  count = local.analyzer_image == null ? 0 : 1

  project          = var.project_id
  region           = var.region
  name             = "secmon-alert-digest"
  description      = "Daily digest of MEDIUM findings through the analyzer."
  schedule         = var.alerting.digest_schedule
  time_zone        = var.alerting.digest_time_zone
  attempt_deadline = "120s"

  http_target {
    uri         = "${module.analyzer_service[0].uri}/alerts/digest"
    http_method = "POST"
    oidc_token {
      service_account_email = module.iam.emails["scheduler"]
      audience              = module.analyzer_service[0].uri
    }
  }

  depends_on = [module.apis]
}

# ---------------------------------------------------------------------------
# Phase 9: controlled remediation
#
#   analyzer (proposal) --remediation-requests--> remediation service (dry run)
#   admin approval (API) --remediation-requests--> remediation service (execute + verify)
#
# Messages carry only a remediation ID. The remediation service is the only identity with
# a write permission (bucket IAM, restricted by an IAM condition to secmon-remtest-*), and
# it executes only when feature_flags.remediation_enabled = true AND dry_run = false.
# ---------------------------------------------------------------------------

locals {
  remediation_image = lookup(var.images, "remediation", null)
}

module "remediation_service" {
  source = "../../modules/cloud-run"
  count  = local.remediation_image == null ? 0 : 1

  project_id            = var.project_id
  region                = var.region
  name                  = var.service_names.remediation
  image                 = local.remediation_image
  service_account_email = module.iam.emails["remediation"]
  env                   = local.service_env
  labels                = local.common_labels
  max_instances         = 2
  invoker_members = {
    push = module.iam.members["push"]
  }
}

module "remediation_pubsub" {
  source                  = "../../modules/pubsub"
  project_id              = var.project_id
  topic_name              = "remediation-requests"
  dead_letter_topic_name  = "remediation-requests-dead-letter"
  create_tap_subscription = false
  project_number          = data.google_project.this.number
  labels                  = local.common_labels
  publisher_members = {
    analyzer = module.iam.members["analyzer"] # proposals (dry run)
    api      = module.iam.members["api"]      # approvals (cloud API)
  }

  create_push_subscription   = local.remediation_image != null
  push_subscription_suffix   = "remediation"
  push_endpoint              = local.remediation_image != null ? "${module.remediation_service[0].uri}/" : null
  push_audience              = local.remediation_image != null ? module.remediation_service[0].uri : null
  push_service_account_email = module.iam.emails["push"]
  max_delivery_attempts      = var.pubsub_max_delivery_attempts

  depends_on = [module.apis]
}
