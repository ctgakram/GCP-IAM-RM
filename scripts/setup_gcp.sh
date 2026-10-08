#!/usr/bin/env bash
# Bootstrap the dedicated lab project and produce a Terraform plan (Phase 1).
# Never applies changes. Review the plan, then run:
#   terraform -chdir=terraform/environments/lab apply lab.tfplan
#
# Usage: scripts/setup_gcp.sh <project-id> <region>
set -euo pipefail

PROJECT_ID="${1:?usage: setup_gcp.sh <project-id> <region>}"
REGION="${2:?usage: setup_gcp.sh <project-id> <region>}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_DIR="$REPO_ROOT/terraform/environments/lab"

for cmd in gcloud terraform; do
  command -v "$cmd" >/dev/null || { echo "'$cmd' is not on PATH" >&2; exit 1; }
done

echo "==> Checking gcloud login"
ACCOUNT="$(gcloud auth list --filter=status:ACTIVE --format='value(account)')"
[[ -n "$ACCOUNT" ]] || { echo "No active gcloud account. Run: gcloud auth login" >&2; exit 1; }
echo "    active account: $ACCOUNT"

echo "==> Checking Application Default Credentials (used by Terraform)"
gcloud auth application-default print-access-token >/dev/null \
  || { echo "No ADC credentials. Run: gcloud auth application-default login" >&2; exit 1; }

echo "==> Checking project $PROJECT_ID"
STATE="$(gcloud projects describe "$PROJECT_ID" --format='value(lifecycleState)')"
[[ "$STATE" == "ACTIVE" ]] || { echo "Project $PROJECT_ID is not ACTIVE ($STATE)" >&2; exit 1; }

if BILLING="$(gcloud billing projects describe "$PROJECT_ID" --format='value(billingEnabled)')"; then
  [[ "$BILLING" == "True" ]] || { echo "Billing is not enabled on $PROJECT_ID" >&2; exit 1; }
else
  echo "WARNING: could not read billing status; make sure billing is enabled." >&2
fi

echo "==> Setting gcloud default project"
gcloud config set project "$PROJECT_ID" --quiet

echo "==> Enabling bootstrap APIs (serviceusage, cloudresourcemanager)"
gcloud services enable serviceusage.googleapis.com cloudresourcemanager.googleapis.com --project "$PROJECT_ID"

echo "==> Setting ADC quota project"
gcloud auth application-default set-quota-project "$PROJECT_ID"

if [[ ! -f "$TF_DIR/terraform.tfvars" ]]; then
  echo "==> Writing $TF_DIR/terraform.tfvars"
  printf 'project_id  = "%s"\nregion      = "%s"\nenvironment = "lab"\n' "$PROJECT_ID" "$REGION" > "$TF_DIR/terraform.tfvars"
else
  echo "==> Using existing $TF_DIR/terraform.tfvars"
fi

echo "==> terraform init"
terraform -chdir="$TF_DIR" init -input=false

echo "==> terraform plan (nothing is changed yet)"
terraform -chdir="$TF_DIR" plan -input=false -out=lab.tfplan

echo
echo "Plan saved to terraform/environments/lab/lab.tfplan. Review it, then apply with:"
echo "  terraform -chdir=terraform/environments/lab apply lab.tfplan"
