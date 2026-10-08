variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "region" {
  type = string
}

variable "bucket_name" {
  description = "Globally unique bucket name for build source uploads."
  type        = string
}

variable "retention_days" {
  type    = number
  default = 7
}

variable "reader_members" {
  description = "Members allowed to read uploaded build sources, keyed by a stable name."
  type        = map(string)
  default     = {}
}

variable "labels" {
  type    = map(string)
  default = {}
}
