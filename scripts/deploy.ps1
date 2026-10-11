<#
.SYNOPSIS
  Build backend service images with Cloud Build and deploy them with Terraform.

.DESCRIPTION
  1. Builds each service image with Cloud Build, running as the secmon-deployer
     identity. No local Docker is needed.
  2. Pins each image by digest in terraform/environments/lab/images.auto.tfvars.json.
  3. Runs `terraform plan`. With -Apply, applies that saved plan; otherwise prints how to.

  Requires the Phase 1 infrastructure (run setup_gcp.ps1 first).

.EXAMPLE
  .\scripts\deploy.ps1 -ProjectId mcs-capstone-511004
  .\scripts\deploy.ps1 -ProjectId mcs-capstone-511004 -Services ingestion -Apply
#>
param(
    [Parameter(Mandatory = $true)] [string] $ProjectId,
    [string] $Region = "us-central1",
    [string[]] $Services = @("ingestion"),
    [switch] $Apply
)

$ErrorActionPreference = "Stop"
# `powershell -File ... -Services a,b` passes "a,b" as one string; accept both forms.
$Services = @($Services | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$repoRoot = Split-Path -Parent $PSScriptRoot
$tfDir = Join-Path $repoRoot "terraform/environments/lab"
$imagesFile = Join-Path $tfDir "images.auto.tfvars.json"

function Assert-LastExit([string] $what) {
    if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" }
}

function Get-TfOutput([string] $name) {
    $value = terraform -chdir="$tfDir" output -raw $name
    Assert-LastExit "terraform output $name"
    return $value
}

$configured = (Select-String -Path (Join-Path $tfDir "terraform.tfvars") -Pattern '^\s*project_id\s*=\s*"([^"]+)"').Matches.Groups[1].Value
if ($configured -ne $ProjectId) { throw "terraform.tfvars targets '$configured', not '$ProjectId'." }

$repo = Get-TfOutput "artifact_repository_url"
$bucket = Get-TfOutput "build_staging_bucket"
$deployer = (terraform -chdir="$tfDir" output -json service_accounts | ConvertFrom-Json).deployer
Assert-LastExit "terraform output service_accounts"

$tag = (git -C $repoRoot rev-parse --short HEAD).Trim()
if (git -C $repoRoot status --porcelain) { $tag = "$tag-dirty-$(Get-Date -Format yyyyMMddHHmmss)" }

$images = @{}
if (Test-Path $imagesFile) {
    (Get-Content $imagesFile -Raw | ConvertFrom-Json).images.PSObject.Properties |
        ForEach-Object { $images[$_.Name] = $_.Value }
}

foreach ($service in $Services) {
    $image = "${repo}/${service}:${tag}"
    Write-Host "==> Building $image with Cloud Build (as $deployer)"
    # "dashboard" is the Next.js frontend; everything else is a backend service.
    if ($service -eq "dashboard") {
        $source = Join-Path $repoRoot "frontend"
        $substitutions = "_IMAGE=$image"
    } else {
        $source = Join-Path $repoRoot "backend"
        $substitutions = "_SERVICE=$service,_IMAGE=$image"
    }
    gcloud builds submit $source `
        --project $ProjectId `
        --region $Region `
        --config (Join-Path $source "cloudbuild.yaml") `
        --service-account "projects/$ProjectId/serviceAccounts/$deployer" `
        --gcs-source-staging-dir "gs://$bucket/source" `
        --substitutions $substitutions
    Assert-LastExit "Cloud Build for $service"

    $digest = gcloud artifacts docker images describe $image --project $ProjectId "--format=value(image_summary.digest)"
    Assert-LastExit "image digest lookup for $service"
    $images[$service] = "${repo}/${service}@${digest}"
    Write-Host "    pinned $($images[$service])"
}

$json = @{ images = $images } | ConvertTo-Json -Depth 3
[IO.File]::WriteAllText($imagesFile, $json, (New-Object Text.UTF8Encoding($false)))

Write-Host "==> terraform plan"
terraform -chdir="$tfDir" plan -input=false "-out=deploy.tfplan"
Assert-LastExit "terraform plan"

if ($Apply) {
    terraform -chdir="$tfDir" apply -input=false deploy.tfplan
    Assert-LastExit "terraform apply"
} else {
    Write-Host ""
    Write-Host "Review the plan, then apply with:"
    Write-Host "  terraform -chdir=terraform/environments/lab apply deploy.tfplan"
}
