# Starting `pmvmware` on Windows (On-Demand & Autostart)

## Overview

- **[`Start-Pmvmware.ps1`](./Start-Pmvmware.ps1)** — Manual on-demand launcher. Starts `mock_pmproxy` (`127.0.0.1:44323`) + `pmvmware` (`127.0.0.1:8783`, `--serve all`, `fixtures/sim_inventory.json`) by default, or connects to real `pmproxy` (`127.0.0.1:44322`) with `-Live`.
- **[`Stop-Pmvmware.ps1`](./Stop-Pmvmware.ps1)** — Cleanly stops `pmvmware` and `mock_pmproxy`.
- **[`Get-PmvmwareStatus.ps1`](./Get-PmvmwareStatus.ps1)** — Probes `mock_pmproxy` (`/sim/status`), `pmvmware` (`/api/fleet/summary`), and the `pmvmware` Scheduled Task.
- **[`Register-PmvmwareTask.ps1`](./Register-PmvmwareTask.ps1)** — Registers or removes a Windows Scheduled Task for automatic startup.

## Manual (On-Demand)

```powershell
# Simulated mode (default: mock_pmproxy :44323 + pmvmware :8783)
.\deploy\windows\Start-Pmvmware.ps1

# Live pmproxy mode (:44322)
.\deploy\windows\Start-Pmvmware.ps1 -Live -InventoryFile C:\etc\pmvmware\inventory.json

# Check live health
.\deploy\windows\Get-PmvmwareStatus.ps1

# Stop cleanly
.\deploy\windows\Stop-Pmvmware.ps1
```

## Autostart (Login or Reboot)

```powershell
# Non-admin workstation: auto-starts on user login (default, no UAC needed)
.\deploy\windows\Register-PmvmwareTask.ps1

# Elevated/server host: auto-starts on system reboot before login (run as Administrator)
.\deploy\windows\Register-PmvmwareTask.ps1 -AtStartup

# Live pmproxy mode on login
.\deploy\windows\Register-PmvmwareTask.ps1 -Live -InventoryFile C:\etc\pmvmware\inventory.json

# Remove autostart task
.\deploy\windows\Register-PmvmwareTask.ps1 -Unregister
```

Logs and PID state are written to `%LOCALAPPDATA%\pmvmware\`.
