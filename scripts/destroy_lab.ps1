<#
.SYNOPSIS
  Remove the lab: experiment test resources (optional) and all Terraform-managed infrastructure.

.DESCRIPTION
  Step 1 - test resources created OUTSIDE Terraform by the experiment scripts. They are found
  only by these exact name patterns, so nothing else in the project can match:
    buckets           secmon-remtest-*, secmon-exp3-*, secmon-exp5-*, *-secmon-public-test
    service account   secmon-exp-sa@<project>.iam.gserviceaccount.com
    project IAM       every binding whose member is that service account
  By default they are only LISTED. With -IncludeTestResources they are deleted after you
  type "yes".

  Step 2 - terraform destroy of terraform/environments/lab. Only resources in that state are
  removed: Cloud Run services, Eventarc triggers, Pub/Sub topics and subscriptions, Cloud
  Scheduler jobs, the Firestore database AND ITS DATA, the BigQuery dataset AND ITS TABLES,
  the Artifact Registry repository AND ITS IMAGES, the build staging bucket, alert secrets,
  the Cloud Monitoring alert policy and channel, the platform service accounts and every
  IAM binding Terraform granted. Terraform shows the plan and asks you to type "yes".
  Enabled APIs are left enabled on purpose (deletion_policy = ABANDON).

.EXAMPLE
  .\scripts\destroy_lab.ps1 -ProjectId mcs-capstone-511004 -TestResourcesOnly      # list only
  .\scripts\destroy_lab.ps1 -ProjectId mcs-capstone-511004 -IncludeTestResources  # everything
#>
param(
    [Parameter(Mandatory = $true)] [string] $ProjectId,
    [switch] $IncludeTestResources,
    [switch] $TestResourcesOnly
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$tfDir = Join-Path $repoRoot "terraform/environments/lab"
$tfvars = Join-Path $tfDir "terraform.tfvars"

if (-not (Test-Path $tfvars)) { throw "No terraform.tfvars in $tfDir; nothing to destroy." }
$configured = (Select-String -Path $tfvars -Pattern '^\s*project_id\s*=\s*"([^"]+)"').Matches.Groups[1].Value
if ($configured -ne $ProjectId) {
    throw "terraform.tfvars targets '$configured', not '$ProjectId'. Refusing to continue."
}

# --- step 1: experiment test resources ------------------------------------------------------
$bucketPatterns = @('^secmon-remtest-', '^secmon-exp3-', '^secmon-exp5-', '-secmon-public-test$')
$testSa = "secmon-exp-sa@$ProjectId.iam.gserviceaccount.com"

$buckets = @(gcloud storage buckets list --project $ProjectId "--format=value(name)" |
    Where-Object { $name = $_; $bucketPatterns | Where-Object { $name -match $_ } })
if ($LASTEXITCODE -ne 0) { throw "Could not list buckets." }
$saExists = [bool](gcloud iam service-accounts list --project $ProjectId "--format=value(email)" |
    Where-Object { $_ -eq $testSa })
$policy = gcloud projects get-iam-policy $ProjectId --format=json | ConvertFrom-Json
$saRoles = @($policy.bindings | Where-Object { $_.members -contains "serviceAccount:$testSa" } |
    ForEach-Object { $_.role })

Write-Host "==> Experiment test resources (outside Terraform) in ${ProjectId}:"
if (-not $buckets -and -not $saExists -and -not $saRoles) {
    Write-Host "    none"
} else {
    $buckets | ForEach-Object { Write-Host "    bucket          gs://$_" }
    if ($saExists) { Write-Host "    service account $testSa" }
    $saRoles | ForEach-Object { Write-Host "    project binding $_ -> $testSa" }
    if ($IncludeTestResources) {
        if ((Read-Host "Delete exactly these test resources? Type yes") -ne "yes") { throw "Aborted." }
        foreach ($role in $saRoles) {
            gcloud projects remove-iam-policy-binding $ProjectId --member "serviceAccount:$testSa" --role $role --condition=None --quiet | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Could not remove $role from $testSa." }
        }
        if ($saExists) {
            gcloud iam service-accounts delete $testSa --project $ProjectId --quiet
            if ($LASTEXITCODE -ne 0) { throw "Could not delete $testSa." }
        }
        foreach ($b in $buckets) {
            gcloud storage rm --recursive "gs://$b" --quiet
            if ($LASTEXITCODE -ne 0) { throw "Could not delete gs://$b." }
        }
        Write-Host "    test resources deleted"
    } else {
        Write-Host "    (listed only; run with -IncludeTestResources to delete them)"
    }
}
if ($TestResourcesOnly) { return }

# --- step 2: Terraform-managed infrastructure ------------------------------------------------
Write-Host ""
Write-Host "==> Resources Terraform manages in $ProjectId (only these will be destroyed):"
terraform -chdir="$tfDir" state list
if ($LASTEXITCODE -ne 0) { throw "Could not read Terraform state." }

Write-Host ""
Write-Host "==> terraform destroy (Terraform will ask for confirmation)"
terraform -chdir="$tfDir" destroy
