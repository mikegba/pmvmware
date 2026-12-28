<#
.SYNOPSIS
    Stops running pmvmware and mock_pmproxy processes cleanly.

.EXAMPLE
    .\deploy\windows\Stop-Pmvmware.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$StateDir = Join-Path $env:LOCALAPPDATA "pmvmware"
$PidFile = Join-Path $StateDir "pids.json"

function Stop-IfRunning([int]$PidVal, [string]$Label) {
    $p = Get-Process -Id $PidVal -ErrorAction SilentlyContinue
    if ($p) {
        Write-Host "[pmvmware] Stopping $Label (PID $PidVal)..." -ForegroundColor Yellow
        Stop-Process -Id $PidVal -Force -ErrorAction SilentlyContinue
    }
}

if (Test-Path -LiteralPath $PidFile) {
    try {
        $data = Get-Content -LiteralPath $PidFile -Raw | ConvertFrom-Json
        if ($data.pmvmware_pid) { Stop-IfRunning -PidVal ([int]$data.pmvmware_pid) -Label "pmvmware" }
        if ($data.mock_pmproxy_pid) { Stop-IfRunning -PidVal ([int]$data.mock_pmproxy_pid) -Label "mock_pmproxy" }
    } catch {}
    Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
}

$pyProcs = Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue
foreach ($proc in $pyProcs) {
    $cmd = $proc.CommandLine
    if (-not $cmd) { continue }
    if ($cmd -match "pmvmware_core\.mock_pmproxy") {
        Stop-IfRunning -PidVal ([int]$proc.ProcessId) -Label "mock_pmproxy"
    } elseif ($cmd -match "\bpmvmware_core\b") {
        Stop-IfRunning -PidVal ([int]$proc.ProcessId) -Label "pmvmware"
    }
}

Write-Host "[pmvmware] Stopped." -ForegroundColor Green
