terraform {
  required_version = ">= 1.6"

  required_providers {
    # Exact version is pinned in Phase 1 after checking the current provider release.
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0, < 8.0"
    }
  }

  # Local state for Phase 0. Phase 1 documents an optional GCS backend:
  # backend "gcs" {
  #   bucket = "<lab-project>-tfstate"
  #   prefix = "gcp-security-monitor/lab"
  # }
}
