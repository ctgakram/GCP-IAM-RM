variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "name_prefix" {
  description = "Prefix for service-account IDs (account IDs must be 6-30 characters)."
  type        = string
  default     = "secmon"
}
