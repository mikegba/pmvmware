param(
    [ValidateSet("all", "esx", "cluster", "fleet")]
    [string]$Scope = "fleet",
    [int]$Port = 8783,
    [string]$PmproxyUrl = "http://127.0.0.1:44322",
    [string]$MockScenario = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$ArgsList = @("-m", "pmvmware_core", "--serve", $Scope, "--port", "$Port", "--pmproxy-url", $PmproxyUrl, "--headless")
if ($MockScenario) {
    $ArgsList += @("--mock-scenario", $MockScenario)
}
& python @ArgsList
