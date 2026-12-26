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

## 4. Offline Archive Replay & Scoped `/metrics`

To replay a recorded 20-second JSONL telemetry archive offline, both `--archive-file` and `--allow-archive-dir` are required (fail-closed):

```bash
python -m pmvmware_core --serve fleet --port 8783 \
  --allow-archive-dir /var/lib/pmvmware/archives \
  --archive-file /var/lib/pmvmware/archives/incident.jsonl
```

Security invariants enforced on archive replay:
*   `--archive-file` without `--allow-archive-dir` is refused at startup.
*   Archive paths are resolved via `Path.resolve().is_relative_to()` and opened with `O_NOFOLLOW`; directory traversal (`..`), symlinks (file, parent, or base directory), non-regular files, and files exceeding `16 MiB` or `4,320` ticks are rejected.
*   Plane A `/metrics` automatically matches the active server scope (`pmesx` emits `pmvmware_proxy_psi_pct{...,source="MODELLED"}`, `pmvmcluster` emits per-cluster HA/Dark-Host metrics, and `pmvmfleet` emits estate-wide metrics; optional `?scope=esx|cluster|fleet` obeys allowlist and Wallboard redaction).

## 5. Wallboard Safe Mode & RBAC

Set `PMVMWARE_WALLBOARD=1` (or pass `--wallboard`) to redact hostnames, VM names, datastores, NSX edge IDs, and KEV-host mappings from all responses (including `/metrics`). Set `PMVMWARE_RBAC_TOKEN` to require a constant-time bearer token (`Authorization: Bearer <token>`) to view unredacted identifiers.

## 6. Service Wrappers

*   **Linux (`systemd`):** [packaging/pmvmware.service](./packaging/pmvmware.service)
*   **Windows (PowerShell):** [packaging/run-pmvmware.ps1](./packaging/run-pmvmware.ps1)
