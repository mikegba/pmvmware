# Clean-Clone Installation & Operations Guide (`pmvmware`)

## 1. Prerequisites

*   **Python:** `3.12+` (zero third-party `pip` runtime packages required).
*   **Optional live telemetry backend:** Performance Co-Pilot (`pmcd` + `pmproxy` listening on `http://127.0.0.1:44322`) with `NextGenPMDAs` domains `428` (`pmda_vmware_esxi`), `429` (`pmda_vmware_vcenter`), and `430` (`pmda_vmware_nsx`).
*   **Privileges:** Runs unprivileged (non-admin / non-root) bound to `127.0.0.1` by default.

## 2. Clean-Clone Setup & Verification

```bash
git clone <repo-url> pmvmware
cd pmvmware
python -m unittest discover -s tests -v
```

To install the `pmesx`, `pmvmcluster`, `pmvmfleet`, and `pmvmware` CLI shims into a local virtual environment (no internet access required if `setuptools` is cached, or run directly via `python -m pmvmware_core`):

```bash
python -m pip install --no-build-isolation --no-deps -e .
```

## 3. Running Against Live `pmproxy`

Create a `pmfleet.inventory.v1` allowlist manifest (capped at `1 MiB`) listing only permitted vCenter and ESXi `pmcd` targets:

```json
{
  "schema": "pmfleet.inventory.v1",
  "targets": [
    {
      "pmcd_host": "vc-prod-01.corp.local:44321",
      "role": "vcenter",
      "tags": {"vcenter_id": "vc-prod-01", "site": "M2"},
      "children": [
        {
          "pmcd_host": "esxi-m2-04.corp.local:44321",
          "role": "esxi",
          "tags": {"cluster_id": "cl-m2-core-01", "nsx_edge": "edge-m2-01"}
        }
      ]
    }
  ]
}
```

Launch any scope read-only:

```bash
python -m pmvmware_core --serve fleet --port 8783 \
  --pmproxy-url http://127.0.0.1:44322 \
  --inventory-file /etc/pmvmware/inventory.json \
  --posture-out /var/lib/pcp/pmdas/json/pmhost_posture.json
```

## 4. Local Mock `pmproxy` Simulator & Live Fault Injection

Until live non-prod vCenter/ESXi/NSX `pmproxy` endpoints are reachable, you can exercise the complete live PMAPI path (`BoundedPmapiPool`, `PmapiClient`, `428`/`429`/`430` hydration, on-demand `drilldown_host()`, and `pmfleet.inventory.v1`) locally using `pmvmware-sim`:

```bash
# Start mock pmproxy on loopback :44323 (separate from real pmproxy on :44322)
python -m pmvmware_core.mock_pmproxy --bind 127.0.0.1 --port 44323 --tick-seconds 10

# Launch pmvmware pointing at mock pmproxy with the shipped 40-host / 200-VM manifest
python -m pmvmware_core --serve fleet --port 8783 \
  --pmproxy-url http://127.0.0.1:44323 \
  --inventory-file fixtures/sim_inventory.json \
  --tick-seconds 10
```

Live simulator control endpoints (`127.0.0.1:44323`):
*   `GET /sim/status` — current tick, scenario, entity counts, and active faults.
*   `GET /sim/inventory` — emits a `pmfleet.inventory.v1` JSON manifest matching the simulated estate.
*   `POST /sim/fault` — `{"fault": "<name>", "target": "<host|cluster|edge>", "duration_ticks": 30}` where `<name>` is one of: `apd_cascade`, `noisy_neighbor_cpu`, `vsan_congestion`, `nsx_dpdk_pin`, `lockdown_and_shed`, `mem_balloon_storm`, `nic_drop_storm`, `vcenter_cert_expiry`, `host_disconnect`, `stale_pmda`.
*   `POST /sim/fault/clear` (or `DELETE /sim/fault/<name>`) — clears one or all active faults.
*   `POST /sim/scenario` — `{"scenario": "nominal|apd_cascade|noisy_neighbor_cpu|vsan_congestion|nsx_dpdk_pin|lockdown_and_shed|multi_fault_storm"}`.
*   `POST /sim/tick` / `POST /sim/reset` — manually advance ticks or reset to tick 0.

## 5. Offline Archive Replay & Scoped `/metrics`

Shipped 30-tick enterprise replay fixtures live under `fixtures/archives/` (`enterprise_apd_cascade.jsonl` and `enterprise_multi_fault.jsonl`). Generate additional deterministic archives with:

```bash
python -m pmvmware_core.archive_generator \
  --output fixtures/archives/custom_incident.jsonl \
  --scenario vsan_congestion --ticks 60 --fault-start 10 --fault-end 45
```

To replay a recorded 20-second JSONL telemetry archive offline, both `--archive-file` and `--allow-archive-dir` are required (fail-closed):

```bash
python -m pmvmware_core --serve fleet --port 8783 \
  --allow-archive-dir fixtures/archives \
  --archive-file fixtures/archives/enterprise_multi_fault.jsonl
```

Security invariants enforced on archive replay:
*   `--archive-file` without `--allow-archive-dir` is refused at startup.
*   Archive paths are resolved via `Path.resolve().is_relative_to()` and opened with `O_NOFOLLOW`; directory traversal (`..`), symlinks (file, parent, or base directory), non-regular files, and files exceeding `16 MiB` or `4,320` ticks are rejected.
*   Plane A `/metrics` automatically matches the active server scope (`pmesx` emits `pmvmware_proxy_psi_pct{...,source="MODELLED"}`, `pmvmcluster` emits per-cluster HA/Dark-Host metrics, and `pmvmfleet` emits estate-wide metrics; optional `?scope=esx|cluster|fleet` obeys allowlist and Wallboard redaction).

## 6. Wallboard Safe Mode & RBAC

Set `PMVMWARE_WALLBOARD=1` (or pass `--wallboard`) to redact hostnames, VM names, datastores, NSX edge IDs, and KEV-host mappings from all responses (including `/metrics`). Set `PMVMWARE_RBAC_TOKEN` to require a constant-time bearer token (`Authorization: Bearer <token>`) to view unredacted identifiers.

## 7. Service Wrappers & Autostart Scripts

*   **Linux (`systemd`):** [packaging/pmvmware.service](./packaging/pmvmware.service)
*   **Windows (On-Demand & Task Scheduler Autostart):** [deploy/windows/README.md](./deploy/windows/README.md)
    *   `.\deploy\windows\Start-Pmvmware.ps1` — manual on-demand start (Simulated mode `:44323` + `:8783` by default; pass `-Live` for real `pmproxy` on `:44322`).
    *   `.\deploy\windows\Stop-Pmvmware.ps1` / `.\deploy\windows\Get-PmvmwareStatus.ps1` — stop and live health check.
    *   `.\deploy\windows\Register-PmvmwareTask.ps1` — autostart at user login (non-admin default) or at system reboot (`-AtStartup`, elevated Administrator PowerShell); `-Unregister` to remove.
*   **Windows (Single-Process Foreground Runner):** [packaging/run-pmvmware.ps1](./packaging/run-pmvmware.ps1)
