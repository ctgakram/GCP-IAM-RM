output "project_id" {
  description = "Lab project the infrastructure is deployed into."
  value       = var.project_id
}

output "region" {
  value = var.region
}

output "service_accounts" {
  description = "Service-account emails for each platform component."
  value       = module.iam.emails
}

output "artifact_repository_url" {
  description = "Docker image prefix for `docker push` / Cloud Build."
  value       = module.artifact_registry.repository_url
}

output "pubsub_topic" {
  value = module.pubsub.topic_name
}

output "pubsub_tap_subscription" {
  value = module.pubsub.tap_subscription_name
}

output "build_staging_bucket" {
  value = module.build.staging_bucket
}

output "ingestion_url" {
  description = "Internal-only, IAM-authenticated URL of the ingestion service."
  value       = one(module.ingestion_service[*].uri)
}

output "analyzer_url" {
  description = "Internal-only, IAM-authenticated URL of the analyzer service."
  value       = one(module.analyzer_service[*].uri)
}

output "dashboard_url" {
  description = "Dashboard (behind IAP: sign in with an account listed in dashboard_users)."
  value       = one(module.dashboard_service[*].uri)
}

output "api_url" {
  value = one(module.api_service[*].uri)
}

output "inventory_scan_job" {
  value = one(google_cloud_scheduler_job.inventory_scan[*].name)
}

output "pubsub_push_subscription" {
  value = module.pubsub.push_subscription_name
}

output "eventarc_triggers" {
  value = one(module.eventarc[*].trigger_names)
}

output "pubsub_dead_letter_subscription" {
  value = module.pubsub.dead_letter_subscription_name
}

output "firestore_database" {
  value = module.firestore.database_name
}

output "bigquery_dataset" {
  value = module.bigquery.dataset_id
}

output "bigquery_tables" {
  value = module.bigquery.table_ids
}
