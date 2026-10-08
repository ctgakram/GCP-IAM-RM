variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "name_prefix" {
  description = "Prefix for trigger names."
  type        = string
  default     = "secmon"
}

variable "audit_log_methods" {
  description = "Audit-log methods to deliver, keyed by a short trigger suffix."
  type = map(object({
    service_name = string
    method_name  = string
  }))
}

variable "trigger_service_account_email" {
  description = "Identity Eventarc uses to invoke the destination (needs eventarc.eventReceiver + run.invoker)."
  type        = string
}

variable "destination_service" {
  description = "Cloud Run service receiving the events."
  type        = string
}

variable "destination_region" {
  description = "Region of the destination Cloud Run service."
  type        = string
}

variable "labels" {
  type    = map(string)
  default = {}
}
