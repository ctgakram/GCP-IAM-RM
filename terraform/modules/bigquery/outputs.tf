output "dataset_id" {
  value = google_bigquery_dataset.this.dataset_id
}

output "table_ids" {
  value = sort(keys(google_bigquery_table.this))
}
