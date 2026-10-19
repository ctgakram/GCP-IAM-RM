variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "region" {
  description = "Cloud Run region."
  type        = string
}

variable "name" {
  description = "Cloud Run service name."
  type        = string
}

variable "image" {
  description = "Container image, preferably pinned by digest (…@sha256:…)."
  type        = string
}

variable "service_account_email" {
  description = "Runtime identity of the service."
  type        = string
}

variable "env" {
  description = "Plain (non-secret) environment variables."
  type        = map(string)
  default     = {}
}

variable "ingress" {
  description = "INGRESS_TRAFFIC_INTERNAL_ONLY (default), INGRESS_TRAFFIC_ALL or INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER."
  type        = string
  default     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
}

variable "secret_env" {
  description = "Environment variables read from Secret Manager: NAME => {secret, version}."
  type = map(object({
    secret  = string
    version = string
  }))
  default = {}
}

variable "iap_enabled" {
  description = "Put Identity-Aware Proxy in front of the service (user-facing services only)."
  type        = bool
  default     = false
}

variable "invoker_members" {
  description = "Members granted roles/run.invoker on this service, keyed by a stable name."
  type        = map(string)
  default     = {}
}

variable "min_instances" {
  type    = number
  default = 0
}

variable "max_instances" {
  type    = number
  default = 3
}

variable "concurrency" {
  type    = number
  default = 80
}

variable "cpu" {
  type    = string
  default = "1"
}

variable "memory" {
  type    = string
  default = "512Mi"
}

variable "request_timeout_seconds" {
  type    = number
  default = 60
}

variable "labels" {
  description = "Labels applied to the service and its revisions."
  type        = map(string)
  default     = {}
}
