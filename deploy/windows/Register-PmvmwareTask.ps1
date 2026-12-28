<#
.SYNOPSIS
    Registers or removes the pmvmware Windows Scheduled Task so pmvmware (and mock_pmproxy in
    Simulated default mode) starts automatically at sign-in (non-admin) or reboot (-AtStartup, admin).

.DESCRIPTION
    Mirrors pmhost/deploy/windows/Register-PmhostTask.ps1 and pmfleet/deploy/windows/Register-PmfleetTask.ps1.
    - Non-admin default: AtLogOn trigger for the current user.
    - -AtStartup (requires elevated Administrator PowerShell): AtStartup trigger on system reboot.
    - Default mode: Simulated (starts mock_pmproxy on :44323 + pmvmware on :8783).
    - -Live switch: connects pmvmware to live pmproxy on :44322.

.EXAMPLE
    .\deploy\windows\Register-PmvmwareTask.ps1

.EXAMPLE
    .\deploy\windows\Register-PmvmwareTask.ps1 -AtStartup -Live -InventoryFile C:\etc\pmvmware\inventory.json

.EXAMPLE
    .\deploy\windows\Register-PmvmwareTask.ps1 -Unregister
#>
[CmdletBinding()]
param(
    [string]$TaskName = "pmvmware",
    [string]$AppDir = "",
    [string]$PythonExe = "",
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8783,
    [int]$MockPmproxyPort = 44323,
    [string]$LivePmproxyUrl = "http://127.0.0.1:44322",
    [ValidateSet("all", "esx", "cluster", "fleet")]
    [string]$Scope = "all",
    [string]$InventoryFile = "",
    [switch]$Live,
    [switch]$AtStartup,
    [switch]$NoStartNow,
    [switch]$Unregister
)

$ErrorActionPreference = "Stop"

if ($Unregister) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task '$TaskName'." -ForegroundColor Green
    } else {
        Write-Host "Scheduled task '$TaskName' is not registered." -ForegroundColor Yellow
    }
    return
}

if ([string]::IsNullOrWhiteSpace($AppDir)) {
    $AppDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
} else {
    $AppDir = (Resolve-Path -LiteralPath $AppDir).Path
}

$StartScript = Join-Path $AppDir "deploy\windows\Start-Pmvmware.ps1"
if (-not (Test-Path -LiteralPath $StartScript)) {
    throw "Start-Pmvmware.ps1 not found at '$StartScript'."
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if ($AtStartup -and -not $isAdmin) {
    throw "-AtStartup requires an elevated Administrator PowerShell prompt. Re-run as Administrator or omit -AtStartup for non-admin AtLogOn autostart."
}

$StateDir = Join-Path $env:LOCALAPPDATA "pmvmware"
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
$LogFile = Join-Path $StateDir "autostart.log"

$parts = @(
    "& '$StartScript'",
    "-AppDir '$AppDir'",
    "-BindHost '$BindHost'",
    "-Port $Port",
    "-MockPmproxyPort $MockPmproxyPort",
    "-LivePmproxyUrl '$LivePmproxyUrl'",
    "-Scope '$Scope'",
    "-Foreground"
)
if (-not [string]::IsNullOrWhiteSpace($PythonExe)) { $parts += "-PythonExe '$PythonExe'" }
if (-not [string]::IsNullOrWhiteSpace($InventoryFile)) { $parts += "-InventoryFile '$InventoryFile'" }
if ($Live) { $parts += "-Live" }

$cmd = ($parts -join " ") + " *>&1 | Out-File -FilePath '$LogFile' -Encoding utf8"
$psArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"$cmd`""

$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $psArgs -WorkingDirectory $AppDir
if ($AtStartup) {
    $Trigger = New-ScheduledTaskTrigger -AtStartup
    $Trigger.Delay = "PT15S"
    $Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
} else {
    $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $Trigger.Delay = "PT15S"
    $Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
}

$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 5 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Description "pmvmware VMware & NSX Observability Suite (http://${BindHost}:${Port}/fleet)" `
    -Force | Out-Null

Write-Host "Registered scheduled task '$TaskName' -> http://${BindHost}:${Port}/fleet (mode=$(if ($Live) { 'LIVE' } else { 'SIMULATED' }))" -ForegroundColor Green

if (-not $NoStartNow) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Started scheduled task '$TaskName'." -ForegroundColor Cyan
}
