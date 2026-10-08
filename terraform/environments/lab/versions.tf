terraform {
  required_version = ">= 1.6"

  required_providers {
    # 8.6.0 was the latest release when Phase 1 was written (2026-10); the lock file pins the exact build.
    google = {
      source  = "hashicorp/google"
      version = "~> 8.6"
    }
  }

  # Local state for Phase 0. Phase 1 documents an optional GCS backend:
  # backend "gcs" {
  #   bucket = "<lab-project>-tfstate"
  #   prefix = "gcp-security-monitor/lab"
  # }
}
