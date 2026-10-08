# Event bus between the ingestion service and the analyzer.
#
# Phase 1 creates the topics and the dead-letter inspection subscription.
# The analyzer's push subscription (with retry policy and dead_letter_policy)
# is added in Phase 3, once the analyzer has a Cloud Run URL to push to.

resource "google_pubsub_topic" "events" {
  project = var.project_id
  name    = var.topic_name
  labels  = var.labels
}

resource "google_pubsub_topic" "dead_letter" {
  project = var.project_id
  name    = var.dead_letter_topic_name
  labels  = var.labels
}

# Pull subscription that keeps dead-lettered messages for inspection/debugging.
resource "google_pubsub_subscription" "dead_letter_inspect" {
  project                    = var.project_id
  name                       = "${var.dead_letter_topic_name}-inspect"
  topic                      = google_pubsub_topic.dead_letter.id
  labels                     = var.labels
  message_retention_duration = "604800s" # 7 days
  ack_deadline_seconds       = 60

  expiration_policy {
    ttl = "" # never expire, even when idle
  }
}

# Optional pull subscription that taps the events topic so the pipeline can be
# verified and measured independently of the analyzer. Short retention bounds storage.
resource "google_pubsub_subscription" "events_tap" {
  count = var.create_tap_subscription ? 1 : 0

  project                    = var.project_id
  name                       = "${var.topic_name}-tap"
  topic                      = google_pubsub_topic.events.id
  labels                     = var.labels
  message_retention_duration = "86400s" # 1 day
  ack_deadline_seconds       = 60

  expiration_policy {
    ttl = ""
  }
}

resource "google_pubsub_topic_iam_member" "publishers" {
  for_each = var.publisher_members

  project = var.project_id
  topic   = google_pubsub_topic.events.name
  role    = "roles/pubsub.publisher"
  member  = each.value
}
