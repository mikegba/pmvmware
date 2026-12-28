<#
.SYNOPSIS
    Starts pmvmware on demand (Simulated mode by default, or -Live against real pmproxy).

.DESCRIPTION
    - Default (Simulated): starts mock_pmproxy (127.0.0.1:44323) and pmvmware (127.0.0.1:8783)
      with fixtures/sim_inventory.json.
    - -Live: skips mock_pmproxy and connects pmvmware to real pmproxy (http://127.0.0.1:44322).
    - -Foreground: stays running as a lightweight supervisor for Windows Task Scheduler.

.EXAMPLE
    .\deploy\windows\Start-Pmvmware.ps1

.EXAMPLE
    .\deploy\windows\Start-Pmvmware.ps1 -Live -InventoryFile C:\etc\pmvmware\inventory.json
#>
[CmdletBinding()]
param(
    [string]$AppDir = "",
    [string]$PythonExe = "",
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8783,
    [int]$MockPmproxyPort = 44323,
    [string]$LivePmproxyUrl = "http://127.0.0.1:44322",
    [ValidateSet("all", "esx", "cluster", "fleet")]
    [string]$Scope = "all",
    [int]$TickSeconds = 10,
    [string]$InventoryFile = "",
    [switch]$Live,
    [switch]$Restart,
    [switch]$Foreground
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($AppDir)) {
    $AppDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
} else {
    $AppDir = (Resolve-Path -LiteralPath $AppDir).Path
}

if (-not (Test-Path -LiteralPath (Join-Path $AppDir "pmvmware_core\__main__.py"))) {
    throw "pmvmware checkout not found at '$AppDir' (expected pmvmware_core\__main__.py)."
}

function Resolve-PythonExe([string]$Explicit) {
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        if (-not (Test-Path -LiteralPath $Explicit)) {
            throw "Specified -PythonExe not found: $Explicit"
        }
        return (Resolve-Path -LiteralPath $Explicit).Path
    }
    foreach ($name in @("python.exe", "python3.exe")) {
        $cmds = Get-Command $name -All -ErrorAction SilentlyContinue | Where-Object {
            $_.Source -and ($_.Source -notlike "*\WindowsApps\*")
        }
        if ($cmds) {
            return ($cmds | Select-Object -First 1).Source
        }
    }
    $pf = Get-ChildItem -Path "C:\Program Files\Python3*\python.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending
    if ($pf) {
        return ($pf | Select-Object -First 1).FullName
    }
    throw "Python 3.12+ executable not found. Install Python or pass -PythonExe <path>."
}

function Test-TcpPort([string]$H, [int]$P, [int]$TimeoutMs = 300) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $a = $c.BeginConnect($H, $P, $null, $null)
        if ($a.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { $c.EndConnect($a); return $true }
        return $false
    } catch { return $false } finally { $c.Close() }
}

function Wait-HttpReady([string]$Uri, [int]$TimeoutSeconds = 15) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-WebRequest -UseBasicParsing -Uri $Uri -TimeoutSec 3 -ErrorAction Stop
            if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 400) { return $true }
        } catch {
            Start-Sleep -Milliseconds 350
        }
    }
    return $false
}

if ($Restart) {
    $stopScript = Join-Path $PSScriptRoot "Stop-Pmvmware.ps1"
    if (Test-Path -LiteralPath $stopScript) {
        & $stopScript
        Start-Sleep -Seconds 1
    }
}

$ResolvedPython = Resolve-PythonExe -Explicit $PythonExe
$StateDir = Join-Path $env:LOCALAPPDATA "pmvmware"
$LogDir = Join-Path $StateDir "logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$env:PYTHONUNBUFFERED = "1"
$simProc = $null
$vmProc = $null

$pmproxyUrl = $LivePmproxyUrl
$resolvedInventory = $InventoryFile

if (-not $Live) {
    $pmproxyUrl = "http://${BindHost}:${MockPmproxyPort}"
    if ([string]::IsNullOrWhiteSpace($resolvedInventory)) {
        $resolvedInventory = Join-Path $AppDir "fixtures\sim_inventory.json"
    }
    if (-not (Test-TcpPort -H $BindHost -P $MockPmproxyPort)) {
        Write-Host "[pmvmware] Starting mock_pmproxy on http://${BindHost}:${MockPmproxyPort}..." -ForegroundColor Cyan
        $simProc = Start-Process -FilePath $ResolvedPython `
            -ArgumentList @("-u", "-m", "pmvmware_core.mock_pmproxy", "--bind", $BindHost, "--port", "$MockPmproxyPort", "--tick-seconds", "$TickSeconds") `
            -WorkingDirectory $AppDir `
            -RedirectStandardOutput (Join-Path $LogDir "mock_pmproxy.out.log") `
            -RedirectStandardError (Join-Path $LogDir "mock_pmproxy.err.log") `
            -WindowStyle Hidden -PassThru
        if (-not (Wait-HttpReady -Uri "http://${BindHost}:${MockPmproxyPort}/sim/status" -TimeoutSeconds 12)) {
            Write-Warning "[pmvmware] mock_pmproxy (PID $($simProc.Id)) did not answer /sim/status within 12s."
        }
    } else {
        Write-Host "[pmvmware] mock_pmproxy already listening on ${BindHost}:${MockPmproxyPort}." -ForegroundColor DarkGreen
    }
}

$vmArgs = @(
    "-u", "-m", "pmvmware_core",
    "--serve", $Scope,
    "--bind", $BindHost,
    "--port", "$Port",
    "--pmproxy-url", $pmproxyUrl,
    "--tick-seconds", "$TickSeconds",
    "--headless"
)
if (-not [string]::IsNullOrWhiteSpace($resolvedInventory)) {
    $vmArgs += @("--inventory-file", $resolvedInventory)
}

if (-not (Test-TcpPort -H $BindHost -P $Port)) {
    Write-Host "[pmvmware] Starting pmvmware ($Scope) on http://${BindHost}:${Port}/fleet -> $pmproxyUrl..." -ForegroundColor Cyan
    $vmProc = Start-Process -FilePath $ResolvedPython `
        -ArgumentList $vmArgs `
        -WorkingDirectory $AppDir `
        -RedirectStandardOutput (Join-Path $LogDir "pmvmware.out.log") `
        -RedirectStandardError (Join-Path $LogDir "pmvmware.err.log") `
        -WindowStyle Hidden -PassThru
    if (-not (Wait-HttpReady -Uri "http://${BindHost}:${Port}/api/fleet/summary" -TimeoutSeconds 15)) {
        Write-Warning "[pmvmware] pmvmware (PID $($vmProc.Id)) did not answer /api/fleet/summary within 15s."
    }
} else {
    Write-Host "[pmvmware] pmvmware already listening on ${BindHost}:${Port}." -ForegroundColor DarkGreen
}

$pidData = [ordered]@{
    updated_at       = (Get-Date).ToString("o")
    mode             = if ($Live) { "live" } else { "simulated" }
    mock_pmproxy_pid = if ($simProc -and -not $simProc.HasExited) { $simProc.Id } else { $null }
    pmvmware_pid     = if ($vmProc -and -not $vmProc.HasExited) { $vmProc.Id } else { $null }
}
$pidData | ConvertTo-Json | Set-Content -Path (Join-Path $StateDir "pids.json") -Encoding utf8

Write-Host "[pmvmware] Ready: http://${BindHost}:${Port}/fleet (and /cluster, /esx) | mode=$(if ($Live) { 'LIVE' } else { 'SIMULATED' })" -ForegroundColor Green

if ($Foreground) {
    try {
        while ($true) {
            Start-Sleep -Seconds 30
            if (-not $Live -and $simProc -and $simProc.HasExited -and -not (Test-TcpPort -H $BindHost -P $MockPmproxyPort)) {
                $simProc = Start-Process -FilePath $ResolvedPython `
                    -ArgumentList @("-u", "-m", "pmvmware_core.mock_pmproxy", "--bind", $BindHost, "--port", "$MockPmproxyPort", "--tick-seconds", "$TickSeconds") `
                    -WorkingDirectory $AppDir `
                    -RedirectStandardOutput (Join-Path $LogDir "mock_pmproxy.out.log") `
                    -RedirectStandardError (Join-Path $LogDir "mock_pmproxy.err.log") `
                    -WindowStyle Hidden -PassThru
            }
            if ($vmProc -and $vmProc.HasExited -and -not (Test-TcpPort -H $BindHost -P $Port)) {
                $vmProc = Start-Process -FilePath $ResolvedPython `
                    -ArgumentList $vmArgs `
                    -WorkingDirectory $AppDir `
                    -RedirectStandardOutput (Join-Path $LogDir "pmvmware.out.log") `
                    -RedirectStandardError (Join-Path $LogDir "pmvmware.err.log") `
                    -WindowStyle Hidden -PassThru
            }
        }
    } finally {
        if ($vmProc -and -not $vmProc.HasExited) { Stop-Process -Id $vmProc.Id -Force -ErrorAction SilentlyContinue }
        if ($simProc -and -not $simProc.HasExited) { Stop-Process -Id $simProc.Id -Force -ErrorAction SilentlyContinue }
    }
}
