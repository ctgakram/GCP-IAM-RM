<#
.SYNOPSIS
  Start the API and the dashboard locally, each in its own PowerShell window.

.DESCRIPTION
  -Data lab  : the API reads the REAL lab data (Firestore + BigQuery) with your
               Application Default Credentials (gcloud auth application-default login).
  -Data demo : the API serves the built-in synthetic demo dataset; no GCP access at all.

  Authentication is in local developer mode (AUTH_MODE=local, as LocalUser). That mode is
  refused on Cloud Run. Then open http://localhost:3000 in a browser. Close the two
  windows to stop.

  -RemediationExecute : tell the local API that execution is switched ON in the lab
               (REMEDIATION_ENABLED=true, DRY_RUN=false), so the dashboard offers
               "Approve and execute". Use it only while the lab's feature flags are on: the
               deployed remediation service decides on its own whether to execute.

.EXAMPLE
  .\scripts\start_local.ps1                       # real lab data
  .\scripts\start_local.ps1 -Data demo            # offline demo
  .\scripts\start_local.ps1 -RemediationExecute   # lab data, execution switched on in the lab
#>
param(
    [ValidateSet("lab", "demo")] [string] $Data = "lab",
    [string] $ProjectId = "mcs-capstone-511004",
    [string] $LocalUser = "akramul.net@gmail.com",
    [switch] $RemediationExecute
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $repoRoot "backend"
$frontend = Join-Path $repoRoot "frontend"
$node = Get-ChildItem "$env:LOCALAPPDATA\Programs" -Directory -Filter "node-v*-win-x64" -ErrorAction SilentlyContinue |
    Select-Object -First 1

$apiEnv = "`$env:AUTH_MODE='local'; `$env:LOCAL_USER_EMAIL='$LocalUser'; " + $(if ($Data -eq "lab") {
    "`$env:API_DATA_SOURCE='gcp'; `$env:GCP_PROJECT_ID='$ProjectId'; `$env:GCP_REGION='us-central1'; "
} else { "`$env:API_DATA_SOURCE='demo'; " }) + $(if ($RemediationExecute) {
    "`$env:REMEDIATION_ENABLED='true'; `$env:DRY_RUN='false'; "
} else { "" })
$apiCmd = "$apiEnv Set-Location '$backend'; .\.venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000"

$nodePath = if ($node) { "`$env:Path='$($node.FullName);' + `$env:Path; " } else { "" }
$webCmd = "$nodePath`$env:NEXT_TELEMETRY_DISABLED='1'; `$env:API_BASE_URL='http://127.0.0.1:8000'; Set-Location '$frontend'; " +
    "if (-not (Test-Path .next\BUILD_ID)) { npm run build }; npx next start -p 3000"

Start-Process powershell -ArgumentList "-NoExit", "-Command", $apiCmd -WindowStyle Normal
Start-Process powershell -ArgumentList "-NoExit", "-Command", $webCmd -WindowStyle Normal
Write-Host "API      : http://localhost:8000/api/docs  (data: $Data)"
Write-Host "Dashboard: http://localhost:3000  (starting; give it a few seconds)"
