provider "google" {
  project = var.project_id
  region  = var.region
}

locals {
  # Every resource carries these labels so lab resources are easy to identify and destroy safely.
  common_labels = {
    app         = "gcp-security-monitor"
    environment = var.environment
    managed_by  = "terraform"
  }
}

module "apis" {
  source     = "../../modules/apis"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}

module "iam" {
  source     = "../../modules/iam"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}

module "artifact_registry" {
  source     = "../../modules/artifact-registry"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}

module "pubsub" {
  source     = "../../modules/pubsub"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}

module "firestore" {
  source     = "../../modules/firestore"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}

module "bigquery" {
  source     = "../../modules/bigquery"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}

module "logging" {
  source     = "../../modules/logging"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}

module "cloud_run" {
  source     = "../../modules/cloud-run"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}

module "eventarc" {
  source     = "../../modules/eventarc"
  project_id = var.project_id
  region     = var.region
  labels     = local.common_labels
}
