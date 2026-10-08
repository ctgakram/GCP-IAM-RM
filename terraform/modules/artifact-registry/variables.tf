variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "region" {
  description = "Region of the repository (same as Cloud Run to avoid cross-region pulls)."
  type        = string
}

variable "repository_id" {
  description = "Artifact Registry repository ID."
  type        = string
}

variable "keep_recent_versions" {
  description = "Number of most recent image versions always kept."
  type        = number
  default     = 5
}

variable "delete_older_than_days" {
  description = "Image versions older than this (and not among the most recent) are deleted."
  type        = number
  default     = 30
}

variable "writer_members" {
  description = "Members allowed to push images, keyed by a stable name."
  type        = map(string)
  default     = {}
}

variable "labels" {
  description = "Labels applied to the repository."
  type        = map(string)
  default     = {}
}
