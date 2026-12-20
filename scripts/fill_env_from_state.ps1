# Sync VITE_* and API key lines in .env from cognito/network state JSON files.
param(
    [string]$Env = "dev"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$EnvPath = Join-Path $Root ".env"

function Set-EnvLine([string]$Key, [string]$Value) {
    $lines = @()
    if (Test-Path $EnvPath) { $lines = @(Get-Content $EnvPath -Encoding UTF8) }
    $found = $false
    $lines = $lines | ForEach-Object {
        if ($_.Split('=', 2)[0].Trim() -eq $Key) { $found = $true; "$Key=$Value" } else { $_ }
    }
    if (-not $found) { $lines = @($lines) + "$Key=$Value" }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($EnvPath, $lines, $enc)
}

$cogPath = Join-Path $Root "cognito-state-$Env.json"
$netPath = Join-Path $Root "network_implementation\network-state-$Env.json"

if (Test-Path $cogPath) {
    $cog = Get-Content $cogPath -Raw | ConvertFrom-Json
    if ($cog.pool_id) { Set-EnvLine "VITE_COGNITO_USER_POOL_ID" $cog.pool_id }
    if ($cog.client_id) { Set-EnvLine "VITE_COGNITO_CLIENT_ID" $cog.client_id }
}
if (Test-Path $netPath) {
    $net = Get-Content $netPath -Raw | ConvertFrom-Json
    if ($net.invoke_url) { Set-EnvLine "VITE_API_URL" $net.invoke_url }
}

$apiKey = ""
if (Test-Path $EnvPath) {
    foreach ($ln in (Get-Content $EnvPath -Encoding UTF8)) {
        if ($ln.Split('=', 2)[0].Trim() -eq "API_GATEWAY_API_KEY") {
            $apiKey = $ln.Split('=', 2)[1].Trim()
        }
    }
}
Set-EnvLine "VITE_API_KEY" $apiKey
Set-EnvLine "VITE_AWS_REGION" "us-east-1"
Write-Host "synced VITE_* into .env"
