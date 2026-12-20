# Infra orchestrator for Windows — mirrors deploy.sh steps 1-8 (no frontend).
param(
    [string]$Env = "dev",
    [string]$Region = "us-east-1",
    [string]$AccountId = "",
    [string]$DemoAllowedIp = "",
    [switch]$SkipWaf = $true
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Die($m) { Write-Host "[error] $m" -ForegroundColor Red; exit 1 }

if (-not $AccountId) {
    $AccountId = (aws sts get-caller-identity --query Account --output text 2>$null).Trim()
    if (-not $AccountId) { Die "AWS auth failed — run: aws login --region us-east-1" }
}
if (-not $DemoAllowedIp) { Die "DemoAllowedIp required (pass -DemoAllowedIp or set DEMO_ALLOWED_IP in .env)" }

Write-Host "`n=== 1/8 Storage ===" -ForegroundColor Cyan
python files_implemented/data_storage/provision_storage.py --env $Env --account $AccountId
if ($LASTEXITCODE -ne 0) { Die "storage provision failed" }

Write-Host "`n=== 2/8 Network ===" -ForegroundColor Cyan
$netArgs = @("network_implementation/provision_network.py", "--env", $Env, "--use-crypto", "--demo-allowed-ip", $DemoAllowedIp)
if (-not $SkipWaf) { $netArgs += "--with-waf" }
python @netArgs
if ($LASTEXITCODE -ne 0) { Die "network provision failed" }

$netState = Join-Path $Root "network_implementation\network-state-$Env.json"
if (-not (Test-Path $netState)) { Die "missing $netState" }
$net = Get-Content $netState -Raw | ConvertFrom-Json
$apiId = $net.api_id

Write-Host "`n=== 3/8 IAM (policy dry-run) ===" -ForegroundColor Cyan
Push-Location iam_implementation
python provision_iam.py --env $Env --api-id $apiId --account $AccountId --dry-run
Pop-Location

Write-Host "`n=== 4/8 Cognito ===" -ForegroundColor Cyan
python files_implemented/frontend/provision_cognito.py --env $Env --account $AccountId
if ($LASTEXITCODE -ne 0) { Die "cognito provision failed" }
$cogState = Join-Path $Root "cognito-state-$Env.json"
$cog = Get-Content $cogState -Raw | ConvertFrom-Json

Write-Host "`n=== 5/8 Workflow ===" -ForegroundColor Cyan
python provision_workflow.py --env $Env --account $AccountId --api-id $apiId --cognito-pool-id $cog.pool_id
if ($LASTEXITCODE -ne 0) { Die "workflow provision failed" }
python enable_cors.py --api-id $apiId --stage $Env

Write-Host "`n=== 6/8 Logging ===" -ForegroundColor Cyan
python files_implemented/logging/provision_logging.py --env $Env --account $AccountId

Write-Host "`n=== 7/8 S3 CORS ===" -ForegroundColor Cyan
$storageState = Join-Path $Root "storage-state-$Env.json"
$storage = Get-Content $storageState -Raw | ConvertFrom-Json
python scripts/apply_bucket_cors.py $storage.uploads_bucket $storage.results_bucket

Write-Host "`n=== 8/8 Test users ===" -ForegroundColor Cyan
python create_test_users.py --env $Env --pool-id $cog.pool_id

Write-Host "`n=== Sync .env ===" -ForegroundColor Cyan
& (Join-Path $PSScriptRoot "fill_env_from_state.ps1") -Env $Env
python scripts/fetch_api_key.py --env $Env
& (Join-Path $PSScriptRoot "fill_env_from_state.ps1") -Env $Env

Write-Host "deploy_infra.ps1 complete." -ForegroundColor Green
