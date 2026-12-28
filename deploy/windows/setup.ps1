# BankShield Windows setup (no Docker). Run from the repo root:  .\deploy\windows\setup.ps1
# Idempotent: safe to run again. Installs nothing silently; it tells you what is missing.
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root

function Need($cmd, $wingetId) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        Write-Host "[!] '$cmd' not found. Install it with:  winget install $wingetId" -ForegroundColor Yellow
        return $false
    }
    return $true
}

$ok = $true
$ok = (Need "py" "Python.Python.3.12") -and $ok
# PostgreSQL binaries are located by pg-local.ps1 (PATH or Program Files); it stops with an install hint if missing.
$ok = (Need "node" "OpenJS.NodeJS.LTS") -and $ok
if (-not $ok) { throw "Install the missing tools above, open a new PowerShell, and run this script again." }

# Python venv (backend\.venv-win; the old backend\.venv is a Linux venv)
if (-not (Test-Path "backend\.venv-win\Scripts\python.exe")) {
    Write-Host "[*] Creating backend\.venv-win ..."
    py -3.12 -m venv backend\.venv-win
    if ($LASTEXITCODE -ne 0) { throw "Could not create the Python environment. Is Python 3.12 installed?" }
}
$req = if (Test-Path "backend\requirements.lock") { "backend\requirements.lock" } else { "backend\requirements.txt" }
& backend\.venv-win\Scripts\python.exe -m pip install --upgrade pip
& backend\.venv-win\Scripts\python.exe -m pip install -r $req
if ($LASTEXITCODE -ne 0) { throw "Could not install the Python packages" }

# .env (demo credentials only)
if (-not (Test-Path "backend\.env")) {
    Copy-Item "backend\.env.example" "backend\.env"
    Write-Host "[*] Created backend\.env from .env.example (demo values)."
}

# Service token for event senders (kept if it already exists)
& backend\.venv-win\Scripts\python.exe scripts\ingest_token.py
if ($LASTEXITCODE -ne 0) { throw "Could not create the ingestion token" }

# Key that signs the audit log (kept if it already exists). Before the database is created, so its first rows are signed.
& backend\.venv-win\Scripts\python.exe scripts\audit_log.py key
if ($LASTEXITCODE -ne 0) { throw "Could not create the audit signing key" }
& backend\.venv-win\Scripts\python.exe scripts\mfa.py key
if ($LASTEXITCODE -ne 0) { throw "Could not create the login key" }

# PostgreSQL: private cluster in .pgdata on 127.0.0.1:5440 (no superuser password prompt, no admin rights)
& (Join-Path $PSScriptRoot "pg-local.ps1") init

# Tables and demo users (idempotent). Tests and simulations need them.
Push-Location backend
& .\.venv-win\Scripts\python.exe seed.py
Pop-Location
if ($LASTEXITCODE -ne 0) { throw "Could not create the tables and demo users" }

# Demo bank: its own role and database (demobank_user, random password), the shared token, and its seed data.
& (Join-Path $PSScriptRoot "pg-local.ps1") demobank
& backend\.venv-win\Scripts\python.exe -m demobank.seed
if ($LASTEXITCODE -ne 0) { throw "Could not fill the demo bank" }

# Frontend
Push-Location frontend
npm ci
Pop-Location
if ($LASTEXITCODE -ne 0) { throw "Could not install the console packages" }

Write-Host "`n[+] Setup finished. Next:  .\tasks.ps1 test   then   .\deploy\windows\start.ps1" -ForegroundColor Green
