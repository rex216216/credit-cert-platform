<#
.SYNOPSIS
  Turnkey deploy for the Credit Rating Certificate platform (Windows / PowerShell).

.DESCRIPTION
  One file you can run directly:
      powershell -ExecutionPolicy Bypass -File deploy.ps1

  It will:
    1. Bootstrap .env (auto-detect AWS account id + your public IP; prompt for the
       SES sender email if missing).
    2. Deploy infra via scripts\deploy_infra.ps1: storage -> network -> IAM
       (policy dry-run) -> Cognito -> workflow Lambdas + routes -> CORS -> test users,
       then sync VITE_* + API key into .env.
    3. Build + deploy the React frontend to CloudFront.
    4. Seed a demo certificate (demo_seed.py) for the Bank "verify" demo.
    5. Print the API URL, test logins, and run a /v1/health smoke test.

.PARAMETER Env
  Environment suffix (default: dev).
.PARAMETER AccountId
  Override AWS_ACCOUNT_ID (otherwise auto-detected via STS).
.PARAMETER DemoAllowedIp
  Override DEMO_ALLOWED_IP (otherwise auto-detected from ifconfig.me).
.PARAMETER WithWaf
  Attach the WAF Web ACL (~$5/mo; skipped by default).
.PARAMETER SkipFrontend
  Skip the frontend build + CloudFront deploy.
.PARAMETER SkipDemoSeed
  Skip demo_seed.py.

.NOTES
  Requires: AWS CLI v2 (run `aws login --region us-east-1` first), Python 3,
  Node.js 18+ / npm (unless -SkipFrontend). Region is fixed at us-east-1.
#>
param(
    [string]$Env = "dev",
    [string]$Region = "us-east-1",
    [string]$AccountId = "",
    [string]$DemoAllowedIp = "",
    [switch]$WithWaf,
    [switch]$SkipFrontend,
    [switch]$SkipDemoSeed
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
Set-Location $Root

function Write-Step($m) { Write-Host "`n=== $m ===" -ForegroundColor Cyan }
function Write-Info($m) { Write-Host "  $m" }
function Write-Good($m) { Write-Host "  $m" -ForegroundColor Green }
function Write-Warn2($m) { Write-Host "  [warn] $m" -ForegroundColor Yellow }
function Die($m) { Write-Host "  [error] $m" -ForegroundColor Red -BackgroundColor Black; exit 1 }

# Set/replace a KEY=VALUE line in .env (UTF-8, no BOM).
function Set-EnvLine([string]$Key, [string]$Value) {
    $path = Join-Path $Root ".env"
    $lines = @()
    if (Test-Path $path) { $lines = @(Get-Content $path -Encoding UTF8) }
    $found = $false
    $lines = $lines | ForEach-Object {
        if ($_.Split('=', 2)[0].Trim() -eq $Key) { $found = $true; "$Key=$Value" } else { $_ }
    }
    if (-not $found) { $lines = @($lines) + "$Key=$Value" }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($path, $lines, $enc)
    Set-Item -Path "Env:$Key" -Value $Value   # keep the current session in sync
}

# ---------- preflight ----------
Write-Step "Preflight checks"
foreach ($c in @("aws", "python")) {
    if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { Die "$c not found." }
}
# boto3 needs the CRT extra (awscrt) to read `aws login` SSO cached credentials.
& python -c "import awscrt" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Info "installing botocore[crt] (boto3 needs it for aws login credentials)..."
    & python -m pip install "botocore[crt]" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Die "failed to install botocore[crt]. Run: python -m pip install botocore[crt]" }
    Write-Good "installed botocore[crt]"
}
if (-not $SkipFrontend -and -not (Get-Command npm -ErrorAction SilentlyContinue)) {
    Die "npm not found (install Node 18+ or pass -SkipFrontend)."
}
try {
    $acctFromSts = (aws sts get-caller-identity --query Account --output text 2>$null).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $acctFromSts) { throw "no identity" }
} catch {
    Die "AWS auth failed. Run: aws login --region us-east-1"
}
Write-Info "AWS auth OK - account $acctFromSts"

# ---------- bootstrap .env ----------
Write-Step "Bootstrapping .env"
if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env"; Write-Info "created .env from .env.example" }
. .\scripts\load_env.ps1   # populate $env: from existing .env

# AWS_ACCOUNT_ID
if (-not $AccountId) { $AccountId = $env:AWS_ACCOUNT_ID }
if (-not $AccountId) { $AccountId = $acctFromSts }
Set-EnvLine "AWS_ACCOUNT_ID" $AccountId

# DEMO_ALLOWED_IP
if (-not $DemoAllowedIp) { $DemoAllowedIp = $env:DEMO_ALLOWED_IP }
if (-not $DemoAllowedIp) {
    try {
        $detected = (Invoke-RestMethod -Uri "https://ifconfig.me" -TimeoutSec 5).Trim()
        if ($detected) { $DemoAllowedIp = "$detected/32"; Write-Info "detected public IP: $DemoAllowedIp" }
    } catch { }
}
if (-not $DemoAllowedIp) { Die "DEMO_ALLOWED_IP not set and could not be auto-detected. Set it in .env (your public IP/32) or pass -DemoAllowedIp." }

# SES_SENDER / SES_OVERRIDE_RECIPIENT
if (-not $env:SES_SENDER) {
    $env:SES_SENDER = Read-Host "  Enter a SES-verified sender email (SES_SENDER)"
}
if (-not $env:SES_SENDER) { Die "SES_SENDER required. Verify an email in SES, then re-run." }
if (-not $env:SES_OVERRIDE_RECIPIENT) { $env:SES_OVERRIDE_RECIPIENT = $env:SES_SENDER }

Set-EnvLine "SES_SENDER"             $env:SES_SENDER
Set-EnvLine "SES_OVERRIDE_RECIPIENT" $env:SES_OVERRIDE_RECIPIENT
Set-EnvLine "DEMO_ALLOWED_IP"        $DemoAllowedIp
Set-EnvLine "CREDIT_CERT_ENV"        $Env
Set-EnvLine "AWS_DEFAULT_REGION"     $Region
Write-Good ".env ready: account=$AccountId  ip=$DemoAllowedIp  sender=$($env:SES_SENDER)  env=$Env"

# Kick off SES verification (idempotent).
try {
    aws ses verify-email-identity --email-address $env:SES_SENDER --region $Region 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { Write-Info "SES verification requested for $($env:SES_SENDER) - click the link in the inbox." }
    else { Write-Warn2 "could not request SES verification (verify $($env:SES_SENDER) in the SES console)." }
} catch { Write-Warn2 "could not request SES verification (verify $($env:SES_SENDER) in the SES console)." }

# ---------- infra deploy (reuse the tested orchestrator) ----------
Write-Step "Infra deploy (storage -> network -> IAM -> Cognito -> workflow -> CORS -> users)"
$deployArgs = @("-ExecutionPolicy", "Bypass", "-File", (Join-Path $Root "scripts\deploy_infra.ps1"),
                "-Env", $Env, "-AccountId", $AccountId, "-DemoAllowedIp", $DemoAllowedIp)
if (-not $WithWaf) { $deployArgs += "-SkipWaf" }
& powershell @deployArgs
if ($LASTEXITCODE -ne 0) { Die "infra deploy failed (exit $LASTEXITCODE)." }

# ---------- frontend ----------
if ($SkipFrontend) {
    Write-Warn2 "-SkipFrontend: leaving frontend deploy to you (see DEPLOY.md section 7)."
} else {
    Write-Step "Frontend - build + deploy to CloudFront"
    $webBucket = "credit-cert-web-$Env-$AccountId"
    Push-Location (Join-Path $Root "files_implemented\frontend")
    try {
        if (-not (Test-Path "node_modules")) { npm install; if ($LASTEXITCODE -ne 0) { Die "npm install failed." } }
        npm run build
        if ($LASTEXITCODE -ne 0) { Die "frontend build failed." }
    } finally { Pop-Location }
    aws s3 sync (Join-Path $Root "files_implemented\frontend\dist") "s3://$webBucket/" --delete
    if ($LASTEXITCODE -ne 0) { Die "s3 sync failed." }
    python (Join-Path $Root "network_implementation\provision_cloudfront.py") --env $Env --account $AccountId
    if ($LASTEXITCODE -ne 0) { Die "provision_cloudfront failed." }
}

# ---------- demo cert ----------
if ($SkipDemoSeed) {
    Write-Warn2 "-SkipDemoSeed: no demo certificate seeded."
} else {
    Write-Step "Seeding demo certificate (demo_seed.py)"
    python (Join-Path $Root "demo_seed.py")
    if ($LASTEXITCODE -ne 0) { Write-Warn2 "demo_seed failed - run it manually after confirming API_GATEWAY_API_KEY in .env." }
}

# ---------- summary + smoke test ----------
Write-Step "Done"
$netState = Join-Path $Root "network_implementation\network-state-$Env.json"
$invokeUrl = $null
if (Test-Path $netState) {
    $net = Get-Content $netState -Raw | ConvertFrom-Json
    $invokeUrl = $net.invoke_url
}
Write-Host "Deploy complete." -ForegroundColor Green
# Resolve the CloudFront domain for the frontend so the summary is clickable.
$frontUrl = $null
try {
    $webBucketForFind = "credit-cert-web-$Env-$AccountId"
    $dist = aws cloudfront list-distributions --region $Region --output json 2>$null | ConvertFrom-Json
    $match = $dist.DistributionList.Items | Where-Object { $_.Origins.Items[0].DomainName -like "*$webBucketForFind*" } | Select-Object -First 1
    if ($match) { $frontUrl = "https://$($match.DomainName)" }
} catch { }
if ($frontUrl) {
    Write-Host "  Frontend URL : $frontUrl" -ForegroundColor Green
} else {
    Write-Host "  Frontend URL : see the CloudFront URL printed by provision_cloudfront.py above"
}
if ($invokeUrl) { Write-Host "  API URL (backend, not for browser) : $invokeUrl" }
Write-Host "  Test logins  : sme/employee/reviewer/bank @test.com  (password: Demo123!)"
Write-Host "  .env now has : API_GATEWAY_API_KEY, VITE_API_URL, VITE_API_KEY, VITE_COGNITO_*"
if ($invokeUrl) {
    try {
        $health = (Invoke-RestMethod -Uri "$invokeUrl/v1/health" -TimeoutSec 10 -ErrorAction Stop) | ConvertTo-Json -Compress
        Write-Good "health check: $health"
    } catch { Write-Warn2 "health check failed - open $invokeUrl/v1/health in a browser." }
}
Write-Host "Remember: click the SES verification link for $($env:SES_SENDER) or notify emails won't deliver." -ForegroundColor Yellow
