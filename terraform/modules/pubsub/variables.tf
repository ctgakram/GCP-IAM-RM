variable "project_id" {
  description = "GCP project ID of the dedicated lab project."
  type        = string
}

variable "topic_name" {
  description = "Topic carrying normalized security events."
  type        = string
}

variable "dead_letter_topic_name" {
  description = "Topic receiving messages that could not be processed after retries."
  type        = string
}

variable "publisher_members" {
  description = "Members allowed to publish to the events topic, keyed by a stable name."
  type        = map(string)
  default     = {}
}

variable "project_number" {
  description = "Project number (identifies the Pub/Sub service agent used for dead lettering)."
  type        = string
}

variable "create_push_subscription" {
  description = "Create the analyzer push subscription (must be known at plan time, unlike the URL)."
  type        = bool
  default     = false
}

variable "push_endpoint" {
  description = "Analyzer URL for the push subscription (required when create_push_subscription)."
  type        = string
  default     = null
}

variable "push_audience" {
  description = "OIDC token audience (the analyzer's Cloud Run URL)."
  type        = string
  default     = null
}

variable "push_service_account_email" {
  description = "Identity Pub/Sub puts in the OIDC token; needs run.invoker on the analyzer."
  type        = string
  default     = null
}

variable "retry_minimum_backoff" {
  type    = string
  default = "10s"
}

variable "retry_maximum_backoff" {
  type    = string
  default = "300s"
}

variable "max_delivery_attempts" {
  description = "Delivery attempts before dead-lettering (Pub/Sub allows 5-100)."
  type        = number
  default     = 5
}

variable "create_tap_subscription" {
  description = "Create '<topic>-tap', a pull subscription for verifying/measuring the pipeline."
  type        = bool
  default     = false
}

variable "labels" {
  description = "Labels applied to every resource created by this module."
  type        = map(string)
  default     = {}
}

variable "push_subscription_suffix" {
  description = "Push subscription name: <topic>-<suffix> (the receiving service)."
  type        = string
  default     = "analyzer"
}

variable "dead_letter_subscriber_members" {
  description = "Members allowed to pull/ack the dead-letter inspection subscription (scheduled replay), keyed by a stable name."
  type        = map(string)
  default     = {}
}
