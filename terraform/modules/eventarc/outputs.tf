output "trigger_names" {
  value = sort([for t in google_eventarc_trigger.audit : t.name])
}
