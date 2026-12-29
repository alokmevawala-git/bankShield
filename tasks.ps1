# Task runner for Windows (the Makefile does the same on Linux and CI).
# Usage: .\tasks.ps1 <test|run|sim|lab|eval|reproduce|reproduce-full|thesis|lint-frontend|build-frontend>
param([Parameter(Mandatory=$true, Position=0)][string]$Task)
$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$py = Join-Path $Root "backend\.venv-win\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "Run .\deploy\windows\setup.ps1 first (missing $py)." }

switch ($Task) {
    "test"           { Push-Location (Join-Path $Root "backend"); & $py -m pytest tests -v; Pop-Location }
    "run"            { Push-Location (Join-Path $Root "backend"); & $py -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload; Pop-Location }
    "sim"            { & $py (Join-Path $Root "scripts\run_all_simulations.py") }
    "lab"            { & $py -m lab.run_campaigns --campaigns all --speed fast --seed 1 --replay offline }
    "eval"           { & $py -m eval.run_eval }  # prints only: baseline.json is the pre-P3 result
    "reproduce"      { & $py (Join-Path $Root "scripts\reproduce.py"); exit $LASTEXITCODE }         # about 2 minutes
    "reproduce-full" { & $py (Join-Path $Root "scripts\reproduce.py") --full; exit $LASTEXITCODE }  # about 35 minutes
    "thesis"         { & $py (Join-Path $Root "scripts\thesis.py") pdf; exit $LASTEXITCODE }
    "lint-frontend"  { Push-Location (Join-Path $Root "frontend"); npm run lint; Pop-Location }
    "build-frontend" { Push-Location (Join-Path $Root "frontend"); npm run build; Pop-Location }
    default          { throw "Unknown task '$Task'." }
}
