# Module: iam
# Purpose: Dedicated least-privilege service accounts (Phase 1).
#
# Planned resources:
# google_service_account: ingestion, analyzer, remediation, deployment.
# Role bindings are granted per service; remediation-only permissions are NOT given to the analyzer.
# Every role is documented in docs/iam.md.
#
# Phase 0 skeleton: no resources are created yet.
