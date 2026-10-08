<#
.SYNOPSIS
  Bootstrap the dedicated lab project and produce a Terraform plan (Phase 1).

.DESCRIPTION
  Checks prerequisites, enables the two bootstrap APIs Terraform needs before it can
  manage any other API, writes terraform.tfvars if missing, then runs
  `terraform init` and `terraform plan`. It never applies changes. Review the plan,
  then apply it explicitly:

    terraform -chdir=terraform/environments/lab apply lab.tfplan

.EXAMPLE
  .\scripts\setup_gcp.ps1 -ProjectId mcs-capstone-511004 -Region us-central1
#>
param(
    [Parameter(Mandatory = $true)] [string] $ProjectId,
    [Parameter(Mandatory = $true)] [string] $Region
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$tfDir = Join-Path $repoRoot "terraform/environments/lab"

function Assert-LastExit([string] $what) {
    if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" }
}

foreach ($cmd in "gcloud", "terraform") {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "'$cmd' is not on PATH." }
}

Write-Host "==> Checking gcloud login"
$account = gcloud auth list --filter=status:ACTIVE --format="value(account)"
if (-not $account) { throw "No active gcloud account. Run: gcloud auth login" }
Write-Host "    active account: $account"

Write-Host "==> Checking Application Default Credentials (used by Terraform)"
$null = gcloud auth application-default print-access-token
if ($LASTEXITCODE -ne 0) { throw "No ADC credentials. Run: gcloud auth application-default login" }

Write-Host "==> Checking project $ProjectId"
$state = gcloud projects describe $ProjectId --format="value(lifecycleState)"
Assert-LastExit "gcloud projects describe"
if ($state -ne "ACTIVE") { throw "Project $ProjectId is not ACTIVE (state: $state)" }

$billing = gcloud billing projects describe $ProjectId --format="value(billingEnabled)"
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Could not read billing status; make sure billing is enabled on $ProjectId."
} elseif ($billing -ne "True") {
    throw "Billing is not enabled on $ProjectId. Link a billing account first."
}

Write-Host "==> Setting gcloud default project"
gcloud config set project $ProjectId --quiet
Assert-LastExit "gcloud config set project"

Write-Host "==> Enabling bootstrap APIs (serviceusage, cloudresourcemanager)"
gcloud services enable serviceusage.googleapis.com cloudresourcemanager.googleapis.com --project $ProjectId
Assert-LastExit "gcloud services enable"

Write-Host "==> Setting ADC quota project"
gcloud auth application-default set-quota-project $ProjectId
Assert-LastExit "gcloud auth application-default set-quota-project"

$tfvars = Join-Path $tfDir "terraform.tfvars"
if (-not (Test-Path $tfvars)) {
    Write-Host "==> Writing $tfvars"
    $content = "project_id  = `"$ProjectId`"`nregion      = `"$Region`"`nenvironment = `"lab`"`n"
    [IO.File]::WriteAllText($tfvars, $content, (New-Object Text.UTF8Encoding($false)))
} else {
    Write-Host "==> Using existing $tfvars"
}

Write-Host "==> terraform init"
terraform -chdir="$tfDir" init -input=false
Assert-LastExit "terraform init"

Write-Host "==> terraform plan (nothing is changed yet)"
# Quoted: Windows PowerShell 5.1 would otherwise split -out=lab.tfplan at the dot.
terraform -chdir="$tfDir" plan -input=false "-out=lab.tfplan"
Assert-LastExit "terraform plan"

Write-Host ""
Write-Host "Plan saved to terraform/environments/lab/lab.tfplan. Review it, then apply with:"
Write-Host "  terraform -chdir=terraform/environments/lab apply lab.tfplan"
