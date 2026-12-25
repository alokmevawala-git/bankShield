# Starts BankShield backend (127.0.0.1:8000) and frontend (127.0.0.1:5173) in the background.
# Logs and PIDs go to .\run\.  Stop with .\deploy\windows\stop.ps1
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root
New-Item -ItemType Directory -Force run | Out-Null
$bindHost = if ($env:BIND_HOST) { $env:BIND_HOST } else { "127.0.0.1" }

$py = Join-Path $Root "backend\.venv-win\Scripts\python.exe"
$be = Start-Process -FilePath $py -WorkingDirectory (Join-Path $Root "backend") `
    -ArgumentList @("-m","uvicorn","app.main:app","--host",$bindHost,"--port","8000") `
    -RedirectStandardOutput "run\backend.log" -RedirectStandardError "run\backend.err.log" -PassThru -WindowStyle Hidden
$be.Id | Set-Content run\backend.pid

$fe = Start-Process -FilePath "npm.cmd" -WorkingDirectory (Join-Path $Root "frontend") `
    -ArgumentList @("run","dev","--","--host",$bindHost) `
    -RedirectStandardOutput "run\frontend.log" -RedirectStandardError "run\frontend.err.log" -PassThru -WindowStyle Hidden
$fe.Id | Set-Content run\frontend.pid

Write-Host "[+] Backend  http://${bindHost}:8000  (Swagger /api/v1/docs, health /health)"
Write-Host "[+] Frontend http://${bindHost}:5173"
Write-Host "[*] Logs in .\run\.  Stop with .\deploy\windows\stop.ps1"
