# Stops only the processes that start.ps1 launched (by PID file), including their child processes.
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
foreach ($name in "backend","demobank","frontend") {
    $f = Join-Path $Root "run\$name.pid"
    if (Test-Path $f) {
        $procId = [int](Get-Content $f)
        taskkill /PID $procId /T /F 2>$null | Out-Null
        Remove-Item $f
        Write-Host "[*] Stopped $name (PID $procId)"
    }
}
