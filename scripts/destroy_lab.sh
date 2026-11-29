#!/usr/bin/env bash
# Remove the lab: experiment test resources (optional) and all Terraform-managed infrastructure.
# Same behaviour as destroy_lab.ps1 (see its help for the full list of what is removed).
#
# Step 1 - test resources created OUTSIDE Terraform, matched only by these exact patterns:
#   buckets secmon-remtest-*, secmon-exp3-*, secmon-exp5-*, *-secmon-public-test;
#   service account secmon-exp-sa@<project> and its project IAM bindings.
#   Listed by default; deleted only with --include-test-resources after typing "yes".
# Step 2 - terraform destroy of terraform/environments/lab (Terraform asks for "yes").
#   Enabled APIs are left enabled on purpose.
#
# Usage: scripts/destroy_lab.sh <project-id> [--include-test-resources] [--test-resources-only]
set -euo pipefail

PROJECT_ID="${1:?usage: destroy_lab.sh <project-id> [--include-test-resources] [--test-resources-only]}"
shift
INCLUDE=false
ONLY=false
for arg in "$@"; do
  case "$arg" in
    --include-test-resources) INCLUDE=true ;;
    --test-resources-only) ONLY=true ;;
    *) echo "unknown option $arg" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_DIR="$REPO_ROOT/terraform/environments/lab"
TFVARS="$TF_DIR/terraform.tfvars"

[[ -f "$TFVARS" ]] || { echo "No terraform.tfvars in $TF_DIR; nothing to destroy." >&2; exit 1; }
CONFIGURED="$(sed -nE 's/^[[:space:]]*project_id[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$TFVARS")"
if [[ "$CONFIGURED" != "$PROJECT_ID" ]]; then
  echo "terraform.tfvars targets '$CONFIGURED', not '$PROJECT_ID'. Refusing to continue." >&2
  exit 1
fi

# --- step 1: experiment test resources --------------------------------------------------
TEST_SA="secmon-exp-sa@${PROJECT_ID}.iam.gserviceaccount.com"
mapfile -t BUCKETS < <(gcloud storage buckets list --project "$PROJECT_ID" --format='value(name)' |
  grep -E '^secmon-remtest-|^secmon-exp3-|^secmon-exp5-|-secmon-public-test$' || true)
SA_EXISTS="$(gcloud iam service-accounts list --project "$PROJECT_ID" --format='value(email)' |
  grep -Fx "$TEST_SA" || true)"
mapfile -t SA_ROLES < <(gcloud projects get-iam-policy "$PROJECT_ID" \
  --flatten='bindings[].members' --filter="bindings.members:serviceAccount:${TEST_SA}" \
  --format='value(bindings.role)' || true)

echo "==> Experiment test resources (outside Terraform) in ${PROJECT_ID}:"
if [[ ${#BUCKETS[@]} -eq 0 && -z "$SA_EXISTS" && ${#SA_ROLES[@]} -eq 0 ]]; then
  echo "    none"
else
  for b in "${BUCKETS[@]}"; do echo "    bucket          gs://$b"; done
  [[ -n "$SA_EXISTS" ]] && echo "    service account $TEST_SA"
  for r in "${SA_ROLES[@]}"; do echo "    project binding $r -> $TEST_SA"; done
  if $INCLUDE; then
    read -r -p "Delete exactly these test resources? Type yes: " answer
    [[ "$answer" == "yes" ]] || { echo "Aborted." >&2; exit 1; }
    for r in "${SA_ROLES[@]}"; do
      gcloud projects remove-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:$TEST_SA" \
        --role "$r" --condition=None --quiet >/dev/null
    done
    [[ -n "$SA_EXISTS" ]] && gcloud iam service-accounts delete "$TEST_SA" --project "$PROJECT_ID" --quiet
    for b in "${BUCKETS[@]}"; do gcloud storage rm --recursive "gs://$b" --quiet; done
    echo "    test resources deleted"
  else
    echo "    (listed only; run with --include-test-resources to delete them)"
  fi
fi
$ONLY && exit 0

# --- step 2: Terraform-managed infrastructure ---------------------------------------------
echo
echo "==> Resources Terraform manages in $PROJECT_ID (only these will be destroyed):"
terraform -chdir="$TF_DIR" state list

echo
echo "==> terraform destroy (Terraform will ask for confirmation)"
terraform -chdir="$TF_DIR" destroy
