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
