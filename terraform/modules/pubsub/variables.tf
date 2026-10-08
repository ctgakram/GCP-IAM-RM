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
