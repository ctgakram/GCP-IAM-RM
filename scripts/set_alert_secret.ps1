<#
.SYNOPSIS
  Store an alert-channel secret (SMTP password or Slack webhook) in Secret Manager.

.DESCRIPTION
  The value is typed into a hidden prompt, written to a temporary file WITHOUT a trailing
  newline (gcloud would otherwise store the newline as part of the secret), added as a new
  secret version, and the temporary file is deleted. The value is never printed and never
  stored in the repository, Terraform files or shell history.

  gcloud.cmd is called directly (not gcloud.ps1), so the script works from any folder and
  does not depend on PATH or the execution policy of gcloud's own wrapper. On failure,
  gcloud's error text is shown; on success, the new version is read back to confirm it.

.EXAMPLE
  .\scripts\set_alert_secret.ps1 -Channel email     # Gmail app password
  .\scripts\set_alert_secret.ps1 -Channel slack     # Slack incoming-webhook URL
#>
param(
    [Parameter(Mandatory = $true)] [ValidateSet("email", "slack")] [string] $Channel,
    [string] $ProjectId = "mcs-capstone-511004"
)

$ErrorActionPreference = "Stop"
$secretId = @{ email = "secmon-alert-smtp-password"; slack = "secmon-alert-slack-webhook" }[$Channel]
$prompt = @{ email = "Gmail app password (16 letters; spaces are ignored)"; slack = "Slack webhook URL" }[$Channel]

# -- locate gcloud.cmd ---------------------------------------------------------------------------
$gcloud = (Get-Command gcloud.cmd -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1).Source
if (-not $gcloud) {
    $fallback = Join-Path $env:LOCALAPPDATA "Programs\google-cloud-sdk\bin\gcloud.cmd"
    if (Test-Path $fallback) { $gcloud = $fallback }
}
if (-not $gcloud) { throw "gcloud.cmd not found (PATH or %LOCALAPPDATA%\Programs\google-cloud-sdk\bin). Nothing was stored." }

function Invoke-Gcloud([string[]] $Arguments, [switch] $StdoutOnly) {
    # Native stderr must not become a terminating error: gcloud reports progress on stderr.
    $ErrorActionPreference = "Continue"
    if ($StdoutOnly) {
        $out = & $gcloud @Arguments 2>$null | ForEach-Object { "$_" }
    } else {
        $out = & $gcloud @Arguments 2>&1 | ForEach-Object { "$_" }
    }
    return @{ ExitCode = $LASTEXITCODE; Output = ($out -join "`n") }
}

# -- read the value (hidden) --------------------------------------------------------------------
$secure = Read-Host $prompt -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $value = [Runtime.InteropServices.Marshal]::PtrToStringAuth($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

if ($Channel -eq "email") {
    $value = $value -replace "\s", ""   # Google shows app passwords in groups of four
    if ($value.Length -ne 16) { throw "A Gmail app password has 16 letters; got $($value.Length). Nothing was stored." }
} elseif (-not $value.StartsWith("https://hooks.slack.com/")) {
    throw "A Slack webhook URL starts with https://hooks.slack.com/ - nothing was stored."
}

# -- store it -------------------------------------------------------------------------------------
$tmp = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($tmp, $value, (New-Object Text.UTF8Encoding($false)))
    $value = $null
    $add = Invoke-Gcloud @("secrets", "versions", "add", $secretId, "--data-file=$tmp", "--project=$ProjectId")
    if ($add.ExitCode -ne 0) { throw "gcloud could not add the secret version:`n$($add.Output)" }
} finally {
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    $value = $null
}

# -- confirm --------------------------------------------------------------------------------------
$check = Invoke-Gcloud @("secrets", "versions", "list", $secretId, "--project=$ProjectId",
    "--filter=state=ENABLED", "--limit=1", "--format=value(name)") -StdoutOnly
if ($check.ExitCode -ne 0 -or -not $check.Output.Trim()) {
    throw "gcloud reported success but no enabled version of $secretId was found."
}
Write-Host "Stored $secretId version $($check.Output.Trim()) in project $ProjectId (value not shown)."
