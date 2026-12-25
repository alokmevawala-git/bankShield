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
$ok = (Need "psql" "PostgreSQL.PostgreSQL.16") -and $ok
$ok = (Need "node" "OpenJS.NodeJS.LTS") -and $ok
if (-not $ok) { throw "Install the missing tools above, open a new PowerShell, and run this script again." }

# Python venv (backend\.venv-win; the old backend\.venv is a Linux venv)
if (-not (Test-Path "backend\.venv-win\Scripts\python.exe")) {
    Write-Host "[*] Creating backend\.venv-win ..."
    py -3.12 -m venv backend\.venv-win
}
$req = if (Test-Path "backend\requirements.lock") { "backend\requirements.lock" } else { "backend\requirements.txt" }
& backend\.venv-win\Scripts\python.exe -m pip install --upgrade pip
& backend\.venv-win\Scripts\pip.exe install -r $req

# .env (demo credentials only)
if (-not (Test-Path "backend\.env")) {
    Copy-Item "backend\.env.example" "backend\.env"
    Write-Host "[*] Created backend\.env from .env.example (demo values)."
}

# PostgreSQL role and database. Needs the postgres superuser password you chose at install.
$pgPass = $env:PGPASSWORD
if (-not $pgPass) {
    $sec = Read-Host "PostgreSQL 'postgres' superuser password" -AsSecureString
    $pgPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}
$env:PGPASSWORD = $pgPass
$dbUser = "bankshield_user"; $dbName = "bankshield"
$dbPass = (Select-String -Path backend\.env -Pattern '^POSTGRES_PASSWORD="?([^"]*)"?' | ForEach-Object { $_.Matches[0].Groups[1].Value })
$exists = psql -h 127.0.0.1 -U postgres -tAc "SELECT 1 FROM pg_roles WHERE rolname='$dbUser'"
if (-not $exists) { psql -h 127.0.0.1 -U postgres -c "CREATE USER $dbUser WITH PASSWORD '$dbPass';" }
$exists = psql -h 127.0.0.1 -U postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$dbName'"
if (-not $exists) { psql -h 127.0.0.1 -U postgres -c "CREATE DATABASE $dbName OWNER $dbUser;" }
Remove-Item Env:PGPASSWORD

# Frontend
Push-Location frontend
npm ci
Pop-Location

Write-Host "`n[+] Setup finished. Next:  .\tasks.ps1 test   then   .\deploy\windows\start.ps1" -ForegroundColor Green
