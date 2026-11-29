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

# Push subscription delivering events to the analyzer (created once the analyzer exists;
# gated by a plan-time boolean because the analyzer URL is unknown until it is created).
# Failed deliveries are retried with exponential backoff; after max_delivery_attempts
# (best effort, per Pub/Sub docs) the message moves to the dead-letter topic.
resource "google_pubsub_subscription" "push" {
  count = var.create_push_subscription ? 1 : 0

  project                    = var.project_id
  name                       = "${var.topic_name}-${var.push_subscription_suffix}"
  topic                      = google_pubsub_topic.events.id
  labels                     = var.labels
  ack_deadline_seconds       = 60
  message_retention_duration = "604800s" # 7 days

  push_config {
    push_endpoint = var.push_endpoint
    oidc_token {
      service_account_email = var.push_service_account_email
      audience              = var.push_audience
    }
  }

  retry_policy {
    minimum_backoff = var.retry_minimum_backoff
    maximum_backoff = var.retry_maximum_backoff
  }

  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.dead_letter.id
    max_delivery_attempts = var.max_delivery_attempts
  }

  expiration_policy {
    ttl = ""
  }
}

# Dead lettering is performed by the Pub/Sub service agent, which needs to publish to
# the dead-letter topic and to acknowledge on the source subscription.
resource "google_pubsub_topic_iam_member" "dead_letter_publisher" {
  count = var.create_push_subscription ? 1 : 0

  project = var.project_id
  topic   = google_pubsub_topic.dead_letter.name
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:service-${var.project_number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}

resource "google_pubsub_subscription_iam_member" "dead_letter_subscriber" {
  count = var.create_push_subscription ? 1 : 0

  project      = var.project_id
  subscription = google_pubsub_subscription.push[0].name
  role         = "roles/pubsub.subscriber"
  member       = "serviceAccount:service-${var.project_number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}

resource "google_pubsub_topic_iam_member" "publishers" {
  for_each = var.publisher_members

  project = var.project_id
  topic   = google_pubsub_topic.events.name
  role    = "roles/pubsub.publisher"
  member  = each.value
}

# Phase 11 (D83): the scheduled dead-letter replay pulls from the inspection subscription.
resource "google_pubsub_subscription_iam_member" "dead_letter_inspect_subscribers" {
  for_each = var.dead_letter_subscriber_members

  project      = var.project_id
  subscription = google_pubsub_subscription.dead_letter_inspect.name
  role         = "roles/pubsub.subscriber"
  member       = each.value
}
