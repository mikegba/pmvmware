<#
.SYNOPSIS
    Checks live status of mock_pmproxy, pmvmware, and the pmvmware Scheduled Task.

.EXAMPLE
    .\deploy\windows\Get-PmvmwareStatus.ps1
#>
[CmdletBinding()]
param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8783,
    [int]$MockPmproxyPort = 44323,
    [string]$TaskName = "pmvmware"
)

$ErrorActionPreference = "Continue"

function Probe-Json([string]$Uri) {
    try { return Invoke-RestMethod -Uri $Uri -TimeoutSec 4 -ErrorAction Stop } catch { return $null }
}

$sim = Probe-Json "http://${BindHost}:${MockPmproxyPort}/sim/status"
$vm = Probe-Json "http://${BindHost}:${Port}/api/fleet/summary"

@(
    [pscustomobject]@{
        Component = "mock_pmproxy"
        Status    = if ($sim) { "UP" } else { "DOWN" }
        Endpoint  = "http://${BindHost}:${MockPmproxyPort}"
        Detail    = if ($sim) { "scenario=$($sim.scenario) tick=$($sim.tick) hosts=$($sim.hosts)" } else { "Not running (normal in -Live mode)" }
    }
    [pscustomobject]@{
        Component = "pmvmware"
        Status    = if ($vm) { "UP" } else { "DOWN" }
        Endpoint  = "http://${BindHost}:${Port}/fleet"
        Detail    = if ($vm -and $vm.attribution) { "scope=$($vm.attribution.scope) active=$($vm.attribution.active_count) bad=$($vm.attribution.bad_count) clusters=$($vm.clusters.Count)" } else { "Unreachable" }
    }
) | Format-Table -AutoSize

$t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($t) {
    $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue
    Write-Host "Scheduled Task '$TaskName': State=$($t.State), LastRun=$($info.LastRunTime), LastResult=$($info.LastTaskResult)" -ForegroundColor Cyan
} else {
    Write-Host "Scheduled Task '$TaskName': Not registered." -ForegroundColor DarkGray
}
