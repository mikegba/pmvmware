# `pmvmware` (`pmesx`, `pmvmcluster`, `pmvmfleet`) — Impact-First VMware vSphere & NSX Observability Suite

## System Overview

`pmvmware` is a zero-dependency Python `3.12+` observability suite for **VMware vSphere (ESXi & vCenter)** and **conventional NSX** estates built on the same Questions-First hierarchy, 10-Second Rule (`<10s` triage loop), Honest Measurement (`F1–F10` Anti-Deception Contracts), and Design & Layout Guide discipline as `pmhost` and `pmfleet`.

It polls Performance Co-Pilot (`PCP`) `pmproxy` HTTP PMAPI (`NextGenPMDAs` domains `428`, `429`, and `430`) through a bounded, allowlist-enforced pool — or runs completely offline against a built-in **40-host / 200-VM Mock `pmproxy` PMAPI simulator** (`:44323` with live `/sim/*` fault injection), deterministic 20-second cascading scenarios, or fail-closed JSONL archive replays.

```mermaid
flowchart LR
    VC["vCenter / ESXi / NSX<br/>(NextGenPMDAs 428, 429, 430)"] -->|"PMAPI HTTP :44322"| POOL["BoundedPmapiPool<br/>(Tier-Ordered: vCenter → NSX → ESXi)"]
    SIM["mock_pmproxy :44323<br/>(40 Hosts / 200 VMs + /sim/* Faults)"] -.->|"Simulated PMAPI"| POOL
    ARCH["JSONL 20s Archives<br/>(--allow-archive-dir + O_NOFOLLOW)"] -.-> HUB
    POOL --> HUB["VmwareTelemetryHub<br/>(20s Good-Minute SLOs, G-Test, TDigest)"]
    HUB --> UI["Web UI & APIs<br/>/esx · /cluster · /fleet"]
    HUB --> PA["Plane A: /metrics<br/>(OpenMetrics, Scope-Matched)"]
    HUB --> PB["Plane B: /api/vmware/culprits<br/>(SQLite WAL Top-K Ring)"]
    HUB --> PC["Plane C: pmdajson_posture.v1<br/>(Atomic JSON Export)"]
```

- **Clean-Clone Install, Allowlist & Fault-Injection Guide:** [`INSTALL.md`](./INSTALL.md)
- **Windows On-Demand & Autostart Scripts:** [`deploy/windows/README.md`](./deploy/windows/README.md)
- **Linux `systemd` Service Unit:** [`packaging/pmvmware.service`](./packaging/pmvmware.service)

---

## Three Operator Scopes From One Codebase

| Scope / CLI | Route | Default Port | Primary Triage Remit |
| :--- | :--- | :--- | :--- |
| **`pmesx`** | `/esx` | `8781` | Single ESXi host survival triage: memory state (`428` enum `0=high, 1=soft, 2=hard, 3=low`), per-VM CPU Ready / Co-Stop / disk IOPS / NIC drops / snapshots, LUN `DAVG`/`KAVG`/`QAVG` (`>= 10 IOPS` noise floor, bypassed to `100%` during APD), NIC link health, and pCPU/NUMA skew |
| **`pmvmcluster`** | `/cluster` | `8782` | Single vSphere cluster 20-second Good-Minute SLOs, `P50`/`P95`/`P99`/`Max` ribbons, 6-bucket Dark-Host accounting (`stale_pmda` highest precedence), HA failover deficit, DRS score, vSAN congestion/resync, and allowlisted on-demand `428` drill-down (degrading cleanly under Strict Lockdown Mode) |
| **`pmvmfleet`** | `/fleet` | `8783` | Multi-vCenter, multi-cluster, and NSX estate triage: single-core Edge DPDK saturation, BFD/BGP health, single-pass G-test cohort attribution (`vCenter`, `cluster`, `SKU`, `ESXi build`, `NSX Edge`, `site`), and `pmfleet`-compatible federation envelopes |
| **`pmvmware`** | `/fleet` (all routes) | `8780` | Combined multi-scope server exposing `/esx`, `/cluster`, and `/fleet` from a single process (`--serve all|esx|cluster|fleet`) |

---

## Design & Layout Guide Alignment

Every view enforces the **Host and Platform Health Dashboards Design and Layout Guide** (verified in CI by [`tests/test_guide_compliance.py`](./tests/test_guide_compliance.py)):

1. **Band 0 Persistent Chrome:** Scope switcher (`/fleet`, `/cluster`, `/esx`), window selector (`30m`, `3h`, `24h`), live **Local + UTC dual clock**, freshness/watchdog pill, Wallboard toggle, and interactive **Metric & Threshold Glossary** modal.
2. **Three-State Honest Good-Minute Accounting:** Every SLI and SLO separates **Good**, **Bad**, and **Unknown** intervals (`unknown_pct` explicitly reported; `low_confidence` flagged when coverage drops below threshold) — missing telemetry is never zero-filled into "Healthy".
3. **Canonical Resource Band Ordering:** Resource ribbons always render in **Memory → CPU → Storage (mean latency) → Network** order with WCAG-compliant shaded warning/critical threshold bands and `Hard-Limit Headroom` indicators.
4. **Neutral Cause-Class Hypothesis:** Impact hypotheses use neutral slate framing (`cause_class`, `confidence`, `statement`) rather than alarming verdicts, backed by single-pass G-test cohort slicing.
5. **Plain-Word Holistic Posture Tiles:** Exposes build lifecycle currency and VMSA/KEV advisory posture in plain operational language (`Current / Lagging / End of life`, `Patched / Exposed / Critically exposed`), automatically hidden/redacted in **Wallboard Safe Mode** (`--wallboard` or `PMVMWARE_WALLBOARD=1`).
6. **Collapsed Elastic Context (`<details>`):** Secondary diagnostic metadata stays collapsed by default so the primary 10-second triage loop fits cleanly without vertical clutter.

---

## Three-Plane Federation & `pmfleet` Integration

- **Plane A (`/metrics`, OpenMetrics `0.0.4`):** Automatically matches the active server scope (or `?scope=esx|cluster|fleet`, subject to allowlist and Wallboard redaction). Emits `pmvmware_proxy_psi_pct{...,source="MODELLED"}` for ESXi host impact, per-cluster HA/Dark-Host gauges, and estate-wide SLO & watchdog metrics.
- **Plane B (`/api/vmware/culprits`):** Bounded Top-K culprit VM / LUN / Edge records persisted to an optional SQLite WAL ring (`--culprit-db`) and queryable by `?scope=&target=&k=`.
- **Plane C (`--posture-out`, `pmhost.pmdajson_posture.v1`):** Atomically writes build lifecycle, VMSA/KEV exposure, and certificate expiry posture JSON for ingestion by `pmdajson` / `pmfleet` without lock contention.

---

## HTTP Endpoints & CLI Reference

### HTTP Routes
| Method & Path | Purpose |
| :--- | :--- |
| `GET /` | `302` redirect to the active default scope (`/fleet`, `/cluster`, or `/esx`) |
| `GET /esx`, `/cluster`, `/fleet` | Single-page operator dashboards (served with strict CSP & XSS escaping) |
| `GET /api/esx/snapshot?host=<fqdn>&window=30m\|3h\|24h` | Allowlisted ESXi host survival snapshot & VM/LUN culprits |
| `GET /api/cluster/snapshot?cluster=<id>&window=...` | Cluster Good-Minute SLOs, HA/DRS/vSAN, Dark-Host buckets & ribbons |
| `GET /api/fleet/summary?window=...&vcenter_id=...&cluster_id=...&hardware_sku=...&esxi_build=...&nsx_edge=...&site=...` | Estate-wide SLO summary, G-test attribution, NSX Edge/BFD/BGP & posture |
| `GET /api/vmware/culprits?scope=...&target=...&k=25` | Plane B Top-K culprit ring |
| `GET /api/vmware/posture` | Plane C build lifecycle, certificate expiry, and VMSA/KEV posture summary |
| `GET /api/vmware/drilldown?host=<fqdn>` | Allowlisted on-demand `428` ESXi live drill-down |
| `GET /api/vmware/catalog` | Full `pmvmware.catalog.v1` metric registry, units, and thresholds |
| `GET /metrics[?scope=esx\|cluster\|fleet&host=...&cluster=...]` | Plane A OpenMetrics exposition |

### Key CLI Flags (`python -m pmvmware_core` / `pmesx` / `pmvmcluster` / `pmvmfleet`)
- `--serve all|esx|cluster|fleet` (combined `pmvmware` entry point; default `all`)
- `--bind 127.0.0.1` · `--port <int>` (`8780` all, `8781` esx, `8782` cluster, `8783` fleet)
- `--pmproxy-url http://127.0.0.1:44322` · `--inventory-file <path>` · `--allow-host <pattern>` (repeatable)
- `--mock-scenario <name>` (mutually exclusive with `--archive-file`)
- `--archive-file <path>` + `--allow-archive-dir <dir>` (both required; fail-closed)
- `--tick-seconds <int>` (default `20`) · `--wallboard` · `--headless`
- `--posture-out <path>` · `--culprit-db <path>` · `--lifecycle-catalog <path>` · `--kev-catalog <path>`

---

## Security & Honesty Invariants

- **Strict Target Allowlisting:** `BoundedPmapiPool` only contacts hosts/clusters explicitly declared in `--inventory-file` (`pmfleet.inventory.v1`, capped at `1 MiB`) or `--allow-host` anchored globs; unallowlisted query targets are rejected without upstream requests.
- **Fail-Closed Archive Replay:** `--archive-file` without `--allow-archive-dir` fails immediately at startup. Paths are validated via `Path.resolve().is_relative_to()` and opened with `O_NOFOLLOW`, rejecting `..` traversal, symlinks, non-regular files, and files exceeding `16 MiB` or `4,320` ticks.
- **DNS-Rebinding, CSP & XSS Protection:** Enforces a `Host`-header allowlist matching `--bind`, serves strict `Content-Security-Policy` headers, and escapes all untrusted inventory/PMDA strings in the UI.
- **Wallboard Safe Mode & RBAC:** `--wallboard` / `PMVMWARE_WALLBOARD=1` redacts hostnames, VM names, datastores, NSX Edge IDs, and KEV-host mappings across JSON and `/metrics`; setting `PMVMWARE_RBAC_TOKEN` requires a constant-time `Authorization: Bearer <token>` header to view unredacted identifiers.

---

## Quick Start

### 1. Clean-Clone Setup & Tests (Python 3.12+, Zero Runtime Dependencies)
```bash
git clone https://github.com/mikegba/pmvmware.git
cd pmvmware
python -m unittest discover -s tests -v

# Optional: install pmesx / pmvmcluster / pmvmfleet / pmvmware console shims
python -m pip install --no-build-isolation --no-deps -e .
```

### 2. Windows On-Demand & Autostart Scripts (Recommended on Windows)
Defaults to **Simulated mode** (`mock_pmproxy :44323` + `pmvmware :8783` with `fixtures/sim_inventory.json`); pass `-Live` for real `pmproxy` (`:44322`):

```powershell
# Manual on-demand start, status, and stop
.\deploy\windows\Start-Pmvmware.ps1
.\deploy\windows\Get-PmvmwareStatus.ps1
.\deploy\windows\Stop-Pmvmware.ps1

# Live pmproxy mode (:44322)
.\deploy\windows\Start-Pmvmware.ps1 -Live -InventoryFile C:\etc\pmvmware\inventory.json

# Autostart on login (non-admin default) or pre-login reboot (-AtStartup, Admin PowerShell)
.\deploy\windows\Register-PmvmwareTask.ps1
.\deploy\windows\Register-PmvmwareTask.ps1 -AtStartup
.\deploy\windows\Register-PmvmwareTask.ps1 -Unregister
```

See [`deploy/windows/README.md`](./deploy/windows/README.md) for full details.

### 3. Manual Mock `pmproxy` Simulation Stack & Live Fault Injection (Cross-Platform)
```bash
# Terminal 1: Start Mock pmproxy PMAPI simulator (2 vCenters, 5 clusters, 40 ESXi hosts, 200 VMs, 80 LUNs, 5 NSX Edges)
python -m pmvmware_core.mock_pmproxy --bind 127.0.0.1 --port 44323 --tick-seconds 10

# Terminal 2: Start pmvmware against mock pmproxy over real HTTP PMAPI
python -m pmvmware_core --serve all --port 8783 \
  --pmproxy-url http://127.0.0.1:44323 \
  --inventory-file fixtures/sim_inventory.json \
  --tick-seconds 10
```

Inject or clear faults live without restarting `pmvmware`:
```bash
curl -X POST http://127.0.0.1:44323/sim/fault -H "Content-Type: application/json" \
  -d '{"fault":"vsan_congestion","target":"cl-edc-vsan-01","sku":"PowerEdge R760"}'
curl -X POST http://127.0.0.1:44323/sim/fault/clear -H "Content-Type: application/json" -d '{}'
```

### 4. Offline Cascading Scenarios & Archive Replay
```bash
# Single host noisy-neighbor CPU Ready/Co-Stop
python -m pmvmware_core --serve esx --port 8781 --mock-scenario noisy_neighbor_cpu

# Cluster vSAN congestion + G-test attribution
python -m pmvmware_core --serve cluster --port 8782 --mock-scenario vsan_congestion

# Multi-cluster + NSX Edge single-core DPDK pinning
python -m pmvmware_core --serve fleet --port 8783 --mock-scenario nsx_dpdk_pin

# Offline deterministic 20-second JSONL archive replay
python -m pmvmware_core --serve fleet --port 8783 \
  --allow-archive-dir fixtures/archives \
  --archive-file fixtures/archives/enterprise_multi_fault.jsonl
```

### 5. Live Production `pmproxy` & Linux `systemd`
```bash
python -m pmvmware_core --serve all --port 8783 \
  --pmproxy-url http://127.0.0.1:44322 \
  --inventory-file /etc/pmvmware/inventory.json \
  --posture-out /var/lib/pcp/pmdas/json/pmhost_posture.json
```

See [`INSTALL.md`](./INSTALL.md) for the complete `pmfleet.inventory.v1` schema, all 10 live fault names, archive generator commands, and [`packaging/pmvmware.service`](./packaging/pmvmware.service).

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| `pmvmware_core/` | Core stdlib telemetry hub, `BoundedPmapiPool`, `PmapiClient`, 20s Good-Minute SLO engine, G-test attribution, `TDigest`, `CulpritStore`, `posture_bridge`, `sim_estate`, `mock_pmproxy`, `archive_replay`, `web_server`, and static UI (`ui/`) |
| `pmvmware_core/catalogs/` | Offline ESXi/vCenter build lifecycle and VMSA/KEV advisory catalogs |
| `fixtures/` | `sim_inventory.json` (40-host / 200-VM estate allowlist) and shipped 30-tick JSONL replay archives (`fixtures/archives/`) |
| `deploy/windows/` | Windows on-demand (`Start/Stop/Get-PmvmwareStatus.ps1`) and Task Scheduler autostart (`Register-PmvmwareTask.ps1`) scripts |
| `packaging/` | Linux `systemd` unit (`pmvmware.service`) and single-process PowerShell wrapper (`run-pmvmware.ps1`) |
| `tests/` | `unittest` suite covering SLO/PSI math, Dark-Host & join resolution, attribution & sketches, archive replay security, simulator E2E, Design & Layout Guide compliance, and deploy scripts |
| `.github/workflows/ci.yml` | GitHub Actions CI matrix (`ubuntu-latest` + `windows-latest`, Python 3.12) |
