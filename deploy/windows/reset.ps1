# Reset the lab to a clean state: clear BankShield's events and IP blocks, then reseed both databases.
# Use this between attack runs. Run from the repo root:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\reset.ps1
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root
$py = Join-Path $Root "backend\.venv-win\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "backend\.venv-win is missing. Run .\deploy\windows\setup.ps1 first." }

# Make sure the private cluster is up.
& (Join-Path $PSScriptRoot "pg-local.ps1") start

# Empty the event-derived tables (detections, incidents, risk scores, blocked_ips, security_events) and
# restart their ids. reset_live_db refuses any database that is not the local 'bankshield'.
Write-Host "[*] Clearing BankShield events and IP blocks ..."
& $py -c "from lab.runner import reset_live_db; reset_live_db()"
if ($LASTEXITCODE -ne 0) { throw "Could not reset the BankShield event tables" }

# Make sure the baseline users and seed data are present after the truncate.
Push-Location backend
& $py seed.py
Pop-Location
if ($LASTEXITCODE -ne 0) { throw "Could not create the demo users again" }

# Reseed the demo bank from scratch (drops and recreates its own tables).
Write-Host "[*] Reseeding the demo bank ..."
& $py -m demobank.seed --reset
if ($LASTEXITCODE -ne 0) { throw "Could not reseed the demo bank" }

Write-Host "[+] Reset complete. BankShield events and IP blocks cleared; both databases reseeded." -ForegroundColor Green
