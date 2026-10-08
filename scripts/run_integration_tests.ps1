<#
.SYNOPSIS
  Start the Firestore and Pub/Sub emulators, run the integration tests, stop the emulators.

.DESCRIPTION
  Requires: gcloud with the cloud-firestore-emulator, pubsub-emulator and beta components,
  and Java 21+ on PATH or in JAVA_HOME. No real GCP resources are touched.

.EXAMPLE
  .\scripts\run_integration_tests.ps1
#>
param(
    [int] $FirestorePort = 8681,
    [int] $PubSubPort = 8682
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $env:TEMP "secmon-emulators"
New-Item -ItemType Directory -Force $logDir | Out-Null

if (-not (Get-Command java -ErrorAction SilentlyContinue)) {
    $jre = Get-ChildItem "$env:LOCALAPPDATA\Programs" -Directory -Filter "jdk-21*" -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $jre) { throw "Java 21+ not found. Install a JRE and put it on PATH." }
    $env:Path = "$($jre.FullName)\bin;$env:Path"
}
$gcloud = (Get-Command gcloud.cmd).Source

function Start-Emulator([string] $name, [string[]] $arguments, [int] $port) {
    $proc = Start-Process -FilePath $gcloud -ArgumentList $arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput "$logDir\$name.out.log" -RedirectStandardError "$logDir\$name.err.log"
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline) {
        if (Test-NetConnection 127.0.0.1 -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue) {
            Write-Host "    $name emulator ready on 127.0.0.1:$port"
            return $proc
        }
        Start-Sleep -Seconds 1
    }
    throw "$name emulator did not start; see $logDir"
}

$procs = @()
try {
    Write-Host "==> Starting emulators"
    $procs += Start-Emulator "firestore" @("emulators", "firestore", "start", "--host-port=127.0.0.1:$FirestorePort", "--quiet") $FirestorePort
    $procs += Start-Emulator "pubsub" @("beta", "emulators", "pubsub", "start", "--host-port=127.0.0.1:$PubSubPort", "--quiet") $PubSubPort

    $env:SECMON_TEST_FIRESTORE_EMULATOR = "127.0.0.1:$FirestorePort"
    $env:SECMON_TEST_PUBSUB_EMULATOR = "127.0.0.1:$PubSubPort"

    Write-Host "==> Running integration tests"
    Push-Location (Join-Path $repoRoot "backend")
    try {
        & .\.venv\Scripts\python.exe -m pytest tests/integration -v -p no:warnings
        $testExit = $LASTEXITCODE
    } finally {
        Pop-Location
    }
} finally {
    Write-Host "==> Stopping emulators"
    foreach ($p in $procs) { taskkill /PID $p.Id /T /F 2>&1 | Out-Null }
}
exit $testExit
