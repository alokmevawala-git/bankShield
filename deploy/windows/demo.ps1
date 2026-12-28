# Demo in one step: starts everything, opens the console and plays attack C1 when you press Enter.
# Double-click BankShield-Demo.cmd in the main folder. The attack is played back as events (event-level lab), so nothing
# is really attacked. Stored events and incidents are kept: every run adds a new attack.
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root
$py = Join-Path $Root "backend\.venv-win\Scripts\python.exe"
$console = "http://127.0.0.1:5173"

function Wait-Page($url, $name, $service) {
    $id = [int](Get-Content "run\$service.pid")
    $end = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $end) {
        try { Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 3 | Out-Null; return } catch { Start-Sleep -Seconds 1 }
        if (-not (Get-Process -Id $id -ErrorAction SilentlyContinue)) {   # it gave up: say why, for example a database that needs an upgrade
            $reason = Select-String -Path "run\$service.err.log" -Pattern "RuntimeError: (.+?)(\\x0a|$)" | Select-Object -Last 1
            if ($reason) { throw "$name did not start. $($reason.Matches[0].Groups[1].Value)" }
            break
        }
    }
    throw "$name did not start. Look at the newest files in the folder 'run'."
}

function Invoke-Attack {
    # A new seed gives a new attacker and customer, so the attack becomes an incident of its own.
    $seed = Get-Random -Minimum 1000 -Maximum 1000000
    Write-Host "[*] Playing attack C1 (account takeover) between ordinary customers ..."
    $ErrorActionPreference = "Continue"   # what Python writes to stderr is not a fault of this script
    & $py -m lab.run_campaigns --campaigns C1 --replay live --until-now --no-reset --seed $seed --run-id demo *> run\demo.log
    if ($LASTEXITCODE -eq 0) { Write-Host "[+] Done. Open 'Incidents & Triage' in the console and choose the newest one marked CRITICAL." -ForegroundColor Green }
    else { Write-Host "[!] The attack could not be played. Details: run\demo.log" -ForegroundColor Red }
}

$code = 0
try {
    if (-not (Test-Path $py) -or -not (Test-Path ".pgdata\PG_VERSION") -or -not (Test-Path "frontend\node_modules")) {
        throw "BankShield is not set up yet. Run once: powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\setup.ps1"
    }
    $env:BIND_HOST = "127.0.0.1"   # a demo is only for this computer
    & "$PSScriptRoot\stop.ps1"     # what an earlier demo left running
    foreach ($port in 8000, 8100, 5173) {
        if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
            throw "Another program uses port $port. Close it and start the demo again."
        }
    }
    & "$PSScriptRoot\pg-local.ps1" start
    & "$PSScriptRoot\start.ps1"
    Write-Host "[*] Waiting until everything answers ..."
    Wait-Page "http://127.0.0.1:8000/health" "The BankShield server" "backend"
    Wait-Page $console "The console" "frontend"
    Start-Process $console
    Write-Host ""
    Write-Host "The console is open in your browser. Log in with your password and the code from your phone." -ForegroundColor Cyan
    while ($true) {
        $answer = Read-Host "Press Enter to play the attack, or type Q and Enter to stop everything"
        if ("$answer".Trim() -eq "q") { break }
        Invoke-Attack
    }
} catch {
    Write-Host "[!] $($_.Exception.Message)" -ForegroundColor Red
    $code = 1
}
& "$PSScriptRoot\stop.ps1"
if ($code) { Read-Host "Press Enter to close this window" | Out-Null }
exit $code
