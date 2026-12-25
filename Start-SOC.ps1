# Start the range on Windows. Usage: .\Start-SOC.ps1 [-Soc] [-Bots]
#   -Soc   adds Wazuh, needs ~8 GB RAM
#   -Bots  starts labelled traffic for BOT_HOURS hours
param([switch]$Soc, [switch]$Bots)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path .env)) {
    Write-Error "No .env found. Run: Copy-Item .env.example .env  and set the passwords."
}

$profiles = @("--profile", "range", "--profile", "ml", "--profile", "ui")
if ($Soc) { $profiles += @("--profile", "soc"); $env:WAZUH_ENABLED = "true" } else { $env:WAZUH_ENABLED = "false" }

foreach ($d in "logs/cowrie", "logs/vsftpd", "logs/dvwa", "logs/sar2html", "logs/victim", "data/labels", "models") {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}
docker compose @profiles up -d --build --wait
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
docker compose @profiles ps
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
# Started separately: `up --wait` treats a container that finishes, as the bots do, as a failure.
if ($Bots) {
    docker compose @profiles --profile bots up -d bots
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
Write-Host "Range is up. Dashboard: http://localhost:8081   Grafana: http://localhost:3000" -ForegroundColor Green
if ($Soc) { Write-Host "Wazuh: https://localhost   user admin, password WAZUH_INDEXER_PASSWORD from .env" -ForegroundColor Green }
