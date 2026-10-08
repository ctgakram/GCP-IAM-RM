<#
.SYNOPSIS
  Remove all lab infrastructure created by this project's Terraform.

.DESCRIPTION
  Destroys ONLY the resources recorded in the terraform/environments/lab state:
  service accounts and their role bindings, Pub/Sub topics and subscriptions,
  the Firestore database (and its data), the BigQuery dataset (and its tables),
  and the Artifact Registry repository (and its images).

  Nothing else in the project is touched. Enabled APIs are deliberately left
  enabled (deletion_policy = ABANDON). Terraform shows the full destroy plan and
  asks you to type "yes" before anything is deleted.

.EXAMPLE
  .\scripts\destroy_lab.ps1 -ProjectId mcs-capstone-511004
#>
param(
    [Parameter(Mandatory = $true)] [string] $ProjectId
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

Write-Host "==> Resources Terraform manages in $ProjectId (only these will be destroyed):"
terraform -chdir="$tfDir" state list
if ($LASTEXITCODE -ne 0) { throw "Could not read Terraform state." }

Write-Host ""
Write-Host "==> terraform destroy (Terraform will ask for confirmation)"
terraform -chdir="$tfDir" destroy
