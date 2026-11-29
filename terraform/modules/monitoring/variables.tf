variable "project_id" {
  type = string
}

variable "notification_emails" {
  description = "E-mail addresses notified by the platform health alerts (from tfvars, never committed)."
  type        = list(string)
  default     = []
}

variable "dead_letter_source_subscriptions" {
  description = "Push subscriptions whose dead-lettered messages raise the alert."
  type        = list(string)
}

variable "replay_interval_description" {
  description = "Human-readable replay schedule for the alert documentation."
  type        = string
  default     = "30 minutes"
}

variable "labels" {
  type    = map(string)
  default = {}
}
