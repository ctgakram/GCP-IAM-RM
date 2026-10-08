variable "project_id" {
  description = "ID of the DEDICATED lab GCP project. Never point this at a production project."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid GCP project ID (6-30 chars, lowercase letters, digits, hyphens)."
  }
}

variable "region" {
  description = "GCP region for regional resources (e.g. Cloud Run, Artifact Registry)."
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

variable "service_names" {
  description = "Cloud Run service names."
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

variable "dataset_name" {
  description = "BigQuery dataset for historical analytics."
  type        = string
  default     = "security_monitor"
}

variable "bucket_name" {
  description = "Name of the intentionally misconfigurable TEST bucket used in experiments (null = not created)."
  type        = string
  default     = null
}

variable "feature_flags" {
  description = "Feature switches. Remediation is disabled and dry-run by default."
  type = object({
    remediation_enabled = bool
    dry_run             = bool
    eventarc_enabled    = bool
  })
  default = {
    remediation_enabled = false
    dry_run             = true
    eventarc_enabled    = true
  }
}
