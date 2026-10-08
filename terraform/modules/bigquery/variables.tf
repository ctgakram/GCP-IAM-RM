variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "location" {
  description = "BigQuery dataset location (region, e.g. us-central1)."
  type        = string
}

variable "dataset_id" {
  description = "BigQuery dataset ID."
  type        = string
}

variable "partition_expiration_days" {
  description = "Days after which table partitions are deleted automatically."
  type        = number
  default     = 90
}

variable "editor_members" {
  description = "Members with write access to the dataset's tables, keyed by a stable name."
  type        = map(string)
  default     = {}
}

variable "viewer_members" {
  description = "Members with read access to the dataset's tables, keyed by a stable name."
  type        = map(string)
  default     = {}
}

variable "labels" {
  description = "Labels applied to the dataset and its tables."
  type        = map(string)
  default     = {}
}
