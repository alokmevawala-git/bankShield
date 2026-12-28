# Starts BankShield backend (127.0.0.1:8000), the demo bank (127.0.0.1:8100) and the frontend (127.0.0.1:5173).
# Logs and PIDs go to .\run\.  Stop with .\deploy\windows\stop.ps1
# Set BIND_HOST to the VM host-only address to expose them there. The demo bank is VULNERABLE by default;
# set $env:DEMOBANK_HARDENED='true' before running for the "after" comparison.
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root
New-Item -ItemType Directory -Force run | Out-Null
$bindHost = if ($env:BIND_HOST) { $env:BIND_HOST } else { "127.0.0.1" }
$hardened = if ($env:DEMOBANK_HARDENED) { $env:DEMOBANK_HARDENED } else { "false" }

# A second start would write over the PID files, and stop.ps1 could no longer stop the first one.
foreach ($name in "backend","demobank","frontend") {
    $f = "run\$name.pid"
    if (-not (Test-Path $f)) { continue }
    $old = Get-Process -Id ([int](Get-Content $f)) -ErrorAction SilentlyContinue
    if ($old -and $old.StartTime -le (Get-Item $f).LastWriteTime) { throw "BankShield already runs ($name). Stop it first with .\deploy\windows\stop.ps1" }
}

$py = Join-Path $Root "backend\.venv-win\Scripts\python.exe"
# Rules that group alerts into incidents: version 2, unless the environment or backend\.env chooses another one.
# Tests and experiments do not use this script and stay with version 1, the version of the stored results.
$inFile = (Test-Path backend\.env) -and (Select-String -Path backend\.env -Pattern "^\s*CORRELATION_VERSION\s*=" -Quiet)
$setVersion = -not $env:CORRELATION_VERSION -and -not $inFile
if ($setVersion) { $env:CORRELATION_VERSION = "2" }
$be = Start-Process -FilePath $py -WorkingDirectory (Join-Path $Root "backend") `
    -ArgumentList @("-m","uvicorn","app.main:app","--host",$bindHost,"--port","8000") `
    -RedirectStandardOutput "run\backend.log" -RedirectStandardError "run\backend.err.log" -PassThru -WindowStyle Hidden
$be.Id | Set-Content run\backend.pid
if ($setVersion) { Remove-Item Env:CORRELATION_VERSION }

# Demo bank. It reads demobank\.env; the env vars below override the bind address and the hardened toggle.
$env:DEMOBANK_LISTEN_HOST = $bindHost
$env:DEMOBANK_HARDENED = $hardened
try {
    $bank = Start-Process -FilePath $py -WorkingDirectory $Root `
        -ArgumentList @("-m","demobank") `
        -RedirectStandardOutput "run\demobank.log" -RedirectStandardError "run\demobank.err.log" -PassThru -WindowStyle Hidden
    $bank.Id | Set-Content run\demobank.pid
} finally {
    Remove-Item Env:DEMOBANK_LISTEN_HOST, Env:DEMOBANK_HARDENED -ErrorAction SilentlyContinue
}

$fe = Start-Process -FilePath "npm.cmd" -WorkingDirectory (Join-Path $Root "frontend") `
    -ArgumentList @("run","dev","--","--host",$bindHost) `
    -RedirectStandardOutput "run\frontend.log" -RedirectStandardError "run\frontend.err.log" -PassThru -WindowStyle Hidden
$fe.Id | Set-Content run\frontend.pid

$mode = if ($hardened -eq "true") { "HARDENED" } else { "VULNERABLE" }
Write-Host "[+] Backend   http://${bindHost}:8000  (Swagger /api/v1/docs, health /health)"
Write-Host "[+] Demo bank http://${bindHost}:8100/health  (mode: $mode)"
Write-Host "[+] Frontend  http://${bindHost}:5173"
Write-Host "[*] Logs in .\run\.  Stop with .\deploy\windows\stop.ps1"
