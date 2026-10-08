output "topic_id" {
  value = google_pubsub_topic.events.id
}

output "topic_name" {
  value = google_pubsub_topic.events.name
}

output "dead_letter_topic_id" {
  value = google_pubsub_topic.dead_letter.id
}

output "push_subscription_name" {
  value = one(google_pubsub_subscription.push[*].name)
}

output "tap_subscription_name" {
  value = one(google_pubsub_subscription.events_tap[*].name)
}

output "dead_letter_subscription_name" {
  value = google_pubsub_subscription.dead_letter_inspect.name
}
