variable "project_id" {
  description = "ID of the DEDICATED lab GCP project. Never point this at a production project."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid GCP project ID (6-30 chars, lowercase letters, digits, hyphens)."
  }
}

variable "region" {
  description = "GCP region for regional resources (Cloud Run, Artifact Registry, BigQuery, Firestore)."
  type        = string
}

variable "environment" {
  description = "Deployment environment label."
  type        = string
  default     = "lab"

  validation {
    condition     = contains(["lab", "dev"], var.environment)
    error_message = "environment must be 'lab' or 'dev'. This project is not deployed to production."
  }
}

variable "name_prefix" {
  description = "Prefix for service-account IDs."
  type        = string
  default     = "secmon"
}

variable "service_names" {
  description = "Cloud Run service names (used from Phase 2)."
  type = object({
    ingestion   = string
    analyzer    = string
    api         = string
    remediation = string
    dashboard   = string
  })
  default = {
    ingestion   = "secmon-ingestion"
    analyzer    = "secmon-analyzer"
    api         = "secmon-api"
    remediation = "secmon-remediation"
    dashboard   = "secmon-dashboard"
  }
}

variable "images" {
  description = "Container images by service (ingestion, analyzer, ...), pinned by digest. Written by scripts/deploy.*."
  type        = map(string)
  default     = {}
}

variable "artifact_repository_id" {
  description = "Artifact Registry Docker repository ID."
  type        = string
  default     = "secmon"
}

variable "pubsub_topic_name" {
  description = "Pub/Sub topic for normalized security events. The dead-letter topic is '<name>-dead-letter'."
  type        = string
  default     = "security-events"
}

variable "pubsub_max_delivery_attempts" {
  description = "Delivery attempts to the analyzer before a message is dead-lettered (5-100)."
  type        = number
  default     = 5
}

variable "pubsub_retry_maximum_backoff" {
  description = "Longest retry backoff of the analyzer push subscription (Pub/Sub allows up to 600s)."
  type        = string
  default     = "600s" # Phase 11 (D83): was 300s
}

variable "analyzer_max_instances" {
  description = "Analyzer Cloud Run max instances (scales to zero; the cap bounds burst throughput and cost)."
  type        = number
  default     = 10 # Phase 11 (D83): 3 dead-lettered 0.29% of a 10,000-event burst
}

variable "dead_letter_replay_schedule" {
  description = "Cron schedule of the dead-letter replay job; empty disables it."
  type        = string
  default     = "*/30 * * * *"
}

variable "alerting" {
  description = "Alert channels (secrets go to Secret Manager, not here) and digest schedule."
  type = object({
    slack_enabled     = optional(bool, false)
    email_enabled     = optional(bool, false)
    smtp_host         = optional(string, "")
    smtp_port         = optional(number, 587)
    smtp_username     = optional(string, "")
    email_from        = optional(string, "")
    email_to          = optional(string, "") # comma-separated
    dashboard_url     = optional(string, "http://localhost:3000")
    include_synthetic = optional(bool, false)
    digest_schedule   = optional(string, "0 8 * * *")
    digest_time_zone  = optional(string, "Asia/Dhaka")
  })
  default = {}
}

variable "dashboard_users" {
  description = "Google accounts allowed through IAP to the dashboard (app roles: config/access.yaml)."
  type        = list(string)
  default     = ["akramul.net@gmail.com", "akram.haider@brac.net", "eshkul.next@gmail.com"]
}

variable "inventory_scan_schedule" {
  description = "Cron schedule (UTC) of the Cloud Asset Inventory current-state scan."
  type        = string
  default     = "0 * * * *" # hourly
}

variable "inventory_epoch" {
  description = "Bump to force one full re-evaluation of unchanged inventory state."
  type        = string
  default     = "2"
}

variable "firestore_location" {
  description = "Firestore location ID. null = use var.region."
  type        = string
  default     = null
}

variable "dataset_name" {
  description = "BigQuery dataset for historical analytics."
  type        = string
  default     = "security_monitor"
}

variable "bigquery_partition_expiration_days" {
  description = "BigQuery partition retention in days (keeps lab storage cost bounded)."
  type        = number
  default     = 90
}

variable "bucket_name" {
  description = "Name of the intentionally misconfigurable TEST bucket used in experiments (null = not created; used from Phase 2)."
  type        = string
  default     = null
}

variable "feature_flags" {
  description = "Feature switches passed to the services. Remediation is disabled and dry-run by default."
  type = object({
    remediation_enabled = bool
    dry_run             = bool
    eventarc_enabled    = bool
    compute_api_enabled = optional(bool, false)
  })
  default = {
    remediation_enabled = false
    dry_run             = true
    eventarc_enabled    = true
    compute_api_enabled = false
  }
}
