variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "region" {
  description = "GCP region for regional resources."
  type        = string
}

variable "labels" {
  description = "Labels applied to every resource created by this module."
  type        = map(string)
  default     = {}
}
