output "trigger_names" {
  # The API returns full resource paths after a refresh; keep only the short name.
  value = sort([for t in google_eventarc_trigger.audit : element(split("/", t.name), length(split("/", t.name)) - 1)])
}
