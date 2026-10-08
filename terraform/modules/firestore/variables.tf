variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "location" {
  description = "Firestore location ID (regional, e.g. us-central1, or multi-region, e.g. nam5)."
  type        = string
}

variable "ttl_fields" {
  description = "TTL policies: collection => timestamp field after which documents are deleted."
  type        = map(string)
  default     = {}
}

variable "database_name" {
  description = "Firestore database ID."
  type        = string
  default     = "(default)"
}
