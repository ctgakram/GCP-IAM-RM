#!/usr/bin/env bash
# Remove all lab infrastructure created by this project's Terraform.
# Destroys ONLY resources in the terraform/environments/lab state; enabled APIs are
# left enabled. Terraform shows the destroy plan and asks for "yes" first.
#
# Usage: scripts/destroy_lab.sh <project-id>
set -euo pipefail

PROJECT_ID="${1:?usage: destroy_lab.sh <project-id>}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_DIR="$REPO_ROOT/terraform/environments/lab"
TFVARS="$TF_DIR/terraform.tfvars"

[[ -f "$TFVARS" ]] || { echo "No terraform.tfvars in $TF_DIR; nothing to destroy." >&2; exit 1; }
CONFIGURED="$(sed -nE 's/^[[:space:]]*project_id[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$TFVARS")"
if [[ "$CONFIGURED" != "$PROJECT_ID" ]]; then
  echo "terraform.tfvars targets '$CONFIGURED', not '$PROJECT_ID'. Refusing to continue." >&2
  exit 1
fi

echo "==> Resources Terraform manages in $PROJECT_ID (only these will be destroyed):"
terraform -chdir="$TF_DIR" state list

echo
echo "==> terraform destroy (Terraform will ask for confirmation)"
terraform -chdir="$TF_DIR" destroy
