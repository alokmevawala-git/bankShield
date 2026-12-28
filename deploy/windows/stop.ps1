# Stops only the processes that start.ps1 launched (by PID file), including their child processes.
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
foreach ($name in "backend","demobank","frontend") {
    $f = Join-Path $Root "run\$name.pid"
    if (Test-Path $f) {
        $procId = [int](Get-Content $f)
        # After a restart of the computer, Windows may have given the number to another program. That one started later than the file was written.
        $process = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if (-not $process -or $process.StartTime -gt (Get-Item $f).LastWriteTime) { Remove-Item $f; continue }
        taskkill /PID $procId /T /F 2>$null | Out-Null
        Remove-Item $f
        Write-Host "[*] Stopped $name (PID $procId)"
    }
}
