# Platform health alerting in Cloud Monitoring (Phase 11, D83).
#
# Independent of the analyzer's own alerting: it still fires when the analyzer is down or
# overloaded, which is exactly when messages are dead-lettered.

resource "google_monitoring_notification_channel" "email" {
  for_each = toset(var.notification_emails)

  project      = var.project_id
  display_name = "SecMon operator (${each.key})"
  type         = "email"
  labels       = { email_address = each.value }
  user_labels  = var.labels
}

# Any message dead-lettered from the given push subscriptions: events the pipeline could
# not process after max_delivery_attempts (or remediation requests that kept failing).
resource "google_monitoring_alert_policy" "dead_letters" {
  project      = var.project_id
  display_name = "SecMon: messages dead-lettered"
  combiner     = "OR"
  severity     = "WARNING"
  user_labels  = var.labels

  conditions {
    display_name = "dead_letter_message_count > 0"
    condition_threshold {
      filter = join(" AND ", [
        "resource.type = \"pubsub_subscription\"",
        "metric.type = \"pubsub.googleapis.com/subscription/dead_letter_message_count\"",
        "resource.label.subscription_id = one_of(${join(", ", [for s in var.dead_letter_source_subscriptions : "\"${s}\""])})",
      ])
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
        group_by_fields      = ["resource.label.subscription_id"]
      }
      trigger {
        count = 1
      }
    }
  }

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = <<-EOT
      Messages were moved to a dead-letter topic after the maximum number of delivery attempts.

      * Events (`security-events-analyzer`): the analyzer replays valid events automatically
        every ${var.replay_interval_description}, at most 3 times each. Check the analyzer logs for
        "dead-letter replay", then list what is left:
        `python scripts/replay_dead_letters.py --prefix ""`
      * Remediation requests: never replayed automatically. Inspect
        `remediation-requests-dead-letter-inspect` and the remediation service logs.

      See docs/deployment.md, "Dead-lettered messages".
    EOT
  }

  notification_channels = [for c in google_monitoring_notification_channel.email : c.id]
}
