output "dead_letter_alert_policy" {
  value = google_monitoring_alert_policy.dead_letters.name
}
