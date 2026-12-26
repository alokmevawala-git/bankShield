# BankShield private PostgreSQL cluster (no admin rights, no system service, no Docker).
# Usage (repo root):  .\deploy\windows\pg-local.ps1 [init|start|stop|status|demobank]   (default: init, which also starts)
# demobank: adds the demo bank's own role and database to this cluster and writes demobank\.env (P2b).
# Data lives in .\.pgdata (git-ignored), listens on 127.0.0.1:5440 only, scram-sha-256 auth.
# Uses the PostgreSQL binaries you already installed; it never touches the system server on 5433.
param([ValidateSet("init","start","stop","status","demobank")][string]$Action = "init")
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root
$Port = 5440
$Data = Join-Path $Root ".pgdata"
$PwFile = Join-Path $Root ".pgdata.superuser.pw"   # outside the data dir so initdb sees an empty dir

# Locate the PostgreSQL binaries
$bin = $null
if (Get-Command pg_ctl -ErrorAction SilentlyContinue) { $bin = Split-Path (Get-Command pg_ctl).Source }
else {
    $bin = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\pg_ctl.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1 | ForEach-Object { Split-Path $_.FullName }
}
if (-not $bin) { throw "PostgreSQL binaries not found. Install with: winget install PostgreSQL.PostgreSQL.16" }
$pgctl = Join-Path $bin "pg_ctl.exe"; $initdb = Join-Path $bin "initdb.exe"; $psql = Join-Path $bin "psql.exe"

function Get-EnvValue($name) {
    $m = Select-String -Path backend\.env -Pattern "^$name=`"?([^`"]*)`"?" | Select-Object -First 1
    if ($m) { $m.Matches[0].Groups[1].Value } else { $null }
}

function Start-Cluster {
    & $pgctl -D $Data status *> $null
    if ($LASTEXITCODE -eq 0) { Write-Host "[*] Cluster already running on port $Port"; return }
    # Start-Process (not a pipe): the server keeps inheriting the pipe, which would hang the script.
    # Not -Wait either: it also waits for child processes, so it would wait for the server forever.
    $starter = Start-Process -FilePath $pgctl -ArgumentList @("-D","`"$Data`"","-l","`"$(Join-Path $Data 'server.log')`"","-o","`"-p $Port`"","start") `
        -WindowStyle Hidden -PassThru
    $starter.WaitForExit(60000) | Out-Null   # pg_ctl itself returns once the server accepts connections
    for ($i = 0; $i -lt 30; $i++) {
        & $pgctl -D $Data status *> $null
        if ($LASTEXITCODE -eq 0) { Write-Host "[+] Cluster running on 127.0.0.1:$Port"; return }
        Start-Sleep -Seconds 1
    }
    throw "Cluster did not start; see $Data\server.log"
}

function Initialize-DemoBank {
    if (-not (Test-Path $PwFile)) { throw "No private cluster yet. Run .\deploy\windows\setup.ps1 first." }
    Start-Cluster
    $envFile = Join-Path $Root "demobank\.env"
    if (-not (Test-Path $envFile)) {
        $bytes = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $pw = -join ($bytes | ForEach-Object { $_.ToString("x2") })
        Set-Content -Path $envFile -Encoding ascii -Value @("DEMOBANK_POSTGRES_PORT=$Port", "DEMOBANK_POSTGRES_PASSWORD=$pw", "DEMOBANK_LISTEN_HOST=127.0.0.1")
        Write-Host "[+] Created demobank\.env with a random password"
    }
    $pw = (Select-String -Path $envFile -Pattern '^DEMOBANK_POSTGRES_PASSWORD=([0-9a-f]{48})$').Matches[0].Groups[1].Value
    $env:PGPASSWORD = (Get-Content $PwFile -Raw).Trim()
    try {
        $run = { param($sql) $r = & $psql -h 127.0.0.1 -p $Port -U postgres -w -v ON_ERROR_STOP=1 -tAc $sql; if ($LASTEXITCODE -ne 0) { throw "psql failed" }; $r }
        # A separate login without extra rights: SQL injection in the demo bank must not reach BankShield's tables.
        if (-not (& $run "SELECT 1 FROM pg_roles WHERE rolname='demobank_user'")) { & $run "CREATE ROLE demobank_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE" | Out-Null; Write-Host "[+] Created role demobank_user" }
        & $run "ALTER ROLE demobank_user PASSWORD '$pw'" | Out-Null
        if (-not (& $run "SELECT 1 FROM pg_database WHERE datname='demobank'")) { & $run "CREATE DATABASE demobank OWNER demobank_user" | Out-Null; Write-Host "[+] Created database demobank" }
        & $run "REVOKE ALL ON DATABASE demobank FROM PUBLIC" | Out-Null
    } finally { Remove-Item Env:PGPASSWORD }
    & backend\.venv-win\Scripts\python.exe scripts\ingest_token.py   # shares the event token with the demo bank
    if ($LASTEXITCODE -ne 0) { throw "Could not share the ingestion token" }
    Write-Host "[+] Demo bank database ready on 127.0.0.1:$Port. Next: backend\.venv-win\Scripts\python -m demobank.seed" -ForegroundColor Green
}

switch ($Action) {
    "demobank" { Initialize-DemoBank; return }
    "stop"   { & $pgctl -D $Data -m fast stop; return }
    "status" { & $pgctl -D $Data status; return }
    "start"  { Start-Cluster; return }
}

# ---- init ----
if (-not (Test-Path "backend\.env")) { Copy-Item "backend\.env.example" "backend\.env"; Write-Host "[*] Created backend\.env from .env.example (demo values)." }

if (-not (Test-Path (Join-Path $Data "PG_VERSION"))) {
    if (Test-Path $Data) { Remove-Item -Recurse -Force $Data }
    $bytes = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $super = ([Convert]::ToBase64String($bytes) -replace '[^A-Za-z0-9]','')
    Set-Content -Path $PwFile -Value $super -NoNewline -Encoding ascii
    Write-Host "[*] Running initdb in $Data ..."
    & $initdb -D $Data -U postgres --auth=scram-sha-256 --pwfile=$PwFile -E UTF8 --locale=C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "initdb failed (exit $LASTEXITCODE). If Windows blocked it, do not bypass; report it." }
    Add-Content (Join-Path $Data "postgresql.conf") "`nlisten_addresses = '127.0.0.1'`nport = $Port"
}
Start-Cluster

$env:PGPASSWORD = (Get-Content $PwFile -Raw).Trim()
$dbUser = Get-EnvValue "POSTGRES_USER"; $dbName = Get-EnvValue "POSTGRES_DB"; $dbPass = Get-EnvValue "POSTGRES_PASSWORD"
$q = { param($sql) & $psql -h 127.0.0.1 -p $Port -U postgres -w -tAc $sql }
if (-not (& $q "SELECT 1 FROM pg_roles WHERE rolname='$dbUser'"))   { & $q "CREATE USER $dbUser WITH PASSWORD '$dbPass'" | Out-Null; Write-Host "[+] Created role $dbUser" }
if (-not (& $q "SELECT 1 FROM pg_database WHERE datname='$dbName'")) { & $q "CREATE DATABASE $dbName OWNER $dbUser" | Out-Null; Write-Host "[+] Created database $dbName" }
Remove-Item Env:PGPASSWORD

# Point the backend at this cluster
(Get-Content backend\.env) -replace '^POSTGRES_PORT=.*', "POSTGRES_PORT=`"$Port`"" | Set-Content backend\.env
Write-Host "[+] backend\.env now uses POSTGRES_PORT=$Port. Stop later with:  .\deploy\windows\pg-local.ps1 stop" -ForegroundColor Green
