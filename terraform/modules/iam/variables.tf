variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "name_prefix" {
  description = "Prefix for service-account IDs (account IDs must be 6-30 characters)."
  type        = string
  default     = "secmon"
}

variable "remediation_bucket_prefix" {
  description = "Bucket-name prefix the remediation identity may change (must match remediation.yaml)."
  type        = string
  default     = "secmon-remtest-"
}
