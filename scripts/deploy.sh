#!/usr/bin/env bash
# Build backend service images with Cloud Build and deploy them with Terraform.
# Images are pinned by digest in terraform/environments/lab/images.auto.tfvars.json.
#
# Usage: scripts/deploy.sh <project-id> [region] [services...]   (APPLY=1 to apply the plan)
#   scripts/deploy.sh mcs-capstone-511004 us-central1 ingestion
set -euo pipefail

PROJECT_ID="${1:?usage: deploy.sh <project-id> [region] [services...]}"
REGION="${2:-us-central1}"
shift $(( $# >= 2 ? 2 : $# ))
SERVICES=("${@:-ingestion}")
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_DIR="$REPO_ROOT/terraform/environments/lab"
IMAGES_FILE="$TF_DIR/images.auto.tfvars.json"

CONFIGURED="$(sed -nE 's/^[[:space:]]*project_id[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$TF_DIR/terraform.tfvars")"
[[ "$CONFIGURED" == "$PROJECT_ID" ]] || { echo "terraform.tfvars targets '$CONFIGURED', not '$PROJECT_ID'" >&2; exit 1; }

REPO="$(terraform -chdir="$TF_DIR" output -raw artifact_repository_url)"
BUCKET="$(terraform -chdir="$TF_DIR" output -raw build_staging_bucket)"
DEPLOYER="$(terraform -chdir="$TF_DIR" output -json service_accounts | python3 -c 'import json,sys; print(json.load(sys.stdin)["deployer"])')"

TAG="$(git -C "$REPO_ROOT" rev-parse --short HEAD)"
if [[ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]]; then TAG="$TAG-dirty-$(date +%Y%m%d%H%M%S)"; fi

[[ -f "$IMAGES_FILE" ]] || echo '{"images": {}}' > "$IMAGES_FILE"

for SERVICE in "${SERVICES[@]}"; do
  IMAGE="$REPO/$SERVICE:$TAG"
  echo "==> Building $IMAGE with Cloud Build (as $DEPLOYER)"
  gcloud builds submit "$REPO_ROOT/backend" \
    --project "$PROJECT_ID" \
    --region "$REGION" \
    --config "$REPO_ROOT/backend/cloudbuild.yaml" \
    --service-account "projects/$PROJECT_ID/serviceAccounts/$DEPLOYER" \
    --gcs-source-staging-dir "gs://$BUCKET/source" \
    --substitutions "_SERVICE=$SERVICE,_IMAGE=$IMAGE"

  DIGEST="$(gcloud artifacts docker images describe "$IMAGE" --project "$PROJECT_ID" --format='value(image_summary.digest)')"
  python3 - "$IMAGES_FILE" "$SERVICE" "$REPO/$SERVICE@$DIGEST" <<'PY'
import json, sys
path, service, image = sys.argv[1:4]
data = json.load(open(path))
data.setdefault("images", {})[service] = image
json.dump(data, open(path, "w"), indent=2)
PY
  echo "    pinned $REPO/$SERVICE@$DIGEST"
done

echo "==> terraform plan"
terraform -chdir="$TF_DIR" plan -input=false -out=deploy.tfplan

if [[ "${APPLY:-0}" == "1" ]]; then
  terraform -chdir="$TF_DIR" apply -input=false deploy.tfplan
else
  echo
  echo "Review the plan, then apply with:"
  echo "  terraform -chdir=terraform/environments/lab apply deploy.tfplan"
fi
