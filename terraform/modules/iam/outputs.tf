output "emails" {
  description = "Service-account emails keyed by role in the platform (ingestion, analyzer, ...)."
  value       = { for k, sa in google_service_account.this : k => sa.email }
}

output "members" {
  description = "IAM member strings (serviceAccount:...) keyed like `emails`."
  value       = { for k, sa in google_service_account.this : k => sa.member }
}
