provider "google" {
  project = var.project_id
  region  = var.region

  # Bill API quota to the lab project when Terraform runs with user (ADC) credentials.
  user_project_override = true
  billing_project       = var.project_id
}

locals {
  # Every resource that supports labels carries these, so lab resources are easy to
  # identify and are never confused with anything else in the project.
  common_labels = {
    app         = "gcp-security-monitor"
    environment = var.environment
    managed_by  = "terraform"
  }

  required_apis = [
    "serviceusage.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "logging.googleapis.com",
    "pubsub.googleapis.com",
    "firestore.googleapis.com",
    "bigquery.googleapis.com",
    "cloudasset.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com", # builds images in Phase 2 (no local Docker required)
    "run.googleapis.com",
    "eventarc.googleapis.com",
    "storage.googleapis.com",
  ]
}

module "apis" {
  source     = "../../modules/apis"
  project_id = var.project_id
  services   = local.required_apis
}

module "iam" {
  source      = "../../modules/iam"
  project_id  = var.project_id
  name_prefix = var.name_prefix

  depends_on = [module.apis]
}

module "artifact_registry" {
  source        = "../../modules/artifact-registry"
  project_id    = var.project_id
  region        = var.region
  repository_id = var.artifact_repository_id
  labels        = local.common_labels
  writer_members = {
    deployer = module.iam.members["deployer"]
  }

  depends_on = [module.apis]
}

module "pubsub" {
  source                 = "../../modules/pubsub"
  project_id             = var.project_id
  topic_name             = var.pubsub_topic_name
  dead_letter_topic_name = "${var.pubsub_topic_name}-dead-letter"
  labels                 = local.common_labels
  publisher_members = {
    ingestion = module.iam.members["ingestion"]
  }

  depends_on = [module.apis]
}

module "firestore" {
  source     = "../../modules/firestore"
  project_id = var.project_id
  location   = var.firestore_location != null ? var.firestore_location : var.region

  depends_on = [module.apis]
}

module "bigquery" {
  source                    = "../../modules/bigquery"
  project_id                = var.project_id
  location                  = var.region
  dataset_id                = var.dataset_name
  partition_expiration_days = var.bigquery_partition_expiration_days
  labels                    = local.common_labels
  editor_members = {
    analyzer = module.iam.members["analyzer"]
  }
  viewer_members = {
    api = module.iam.members["api"]
  }

  depends_on = [module.apis]
}

# Added in Phase 2: module "cloud_run", module "eventarc", module "logging".
