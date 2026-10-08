variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "services" {
  description = "API service names to enable, e.g. pubsub.googleapis.com."
  type        = list(string)
}
