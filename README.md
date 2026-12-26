# pmvmware (`pmesx`, `pmvmcluster`, `pmvmfleet`)

Impact-first VMware vSphere and conventional NSX observability suite built on pure Python 3.12+ standard library over PCP `pmproxy` PMAPI (`NextGenPMDAs` domains `428`, `429`, `430`).

## Three Operator Scopes From One Codebase

*   **`pmesx` (`/esx`, default `:8781`):** Single ESXi host survival triage, per-VM CPU Ready / Co-Stop / disk IOPS / net drop / snapshot culprits, LUN `DAVG`/`KAVG`/`QAVG` gated by `>= 10 IOPS` floor (bypassed to `100%` during APD), NIC link health, and pCPU/NUMA skew.
*   **`pmvmcluster` (`/cluster`, default `:8782`):** Single vSphere cluster 20-second Good-Minute SLOs, `P50`/`P95`/`P99`/`Max` ribbons, Dark-Host 6-bucket accounting (`stale_pmda` highest precedence), HA failover deficit, DRS score, vSAN congestion/resync, and allowlisted on-demand `428` drill-down (degrading cleanly under Strict Lockdown Mode).
*   **`pmvmfleet` (`/fleet`, default `:8783`):** Multi-cluster, multi-vCenter, and NSX estate triage, single-core Edge DPDK saturation, BFD/BGP health, single-pass G-test cohort attribution, and `pmfleet`-compatible Plane A (`/metrics`), Plane B (`/api/vmware/culprits`), Plane C (`pmhost.pmdajson_posture.v1`), and `/api/fleet/summary` federation envelopes.

## Quickstart (Offline Cascading Replay Fixtures)

```bash
# Single host noisy-neighbor CPU Ready/Co-Stop
python -m pmvmware_core --serve esx --port 8781 --mock-scenario noisy_neighbor_cpu

# Cluster vSAN congestion + G-test attribution
python -m pmvmware_core --serve cluster --port 8782 --mock-scenario vsan_congestion

# Multi-cluster + NSX Edge single-core DPDK pinning
python -m pmvmware_core --serve fleet --port 8783 --mock-scenario nsx_dpdk_pin

# Offline deterministic JSONL 20-second archive replay (fail-closed directory gate)
python -m pmvmware_core --serve fleet --port 8783 \
  --allow-archive-dir fixtures/archives \
  --archive-file fixtures/archives/enterprise_multi_fault.jsonl
```

## Live PMAPI Simulation Stack (Pre-Non-Prod Development)

Run the standalone Mock `pmproxy` simulator (`2 vCenters`, `5 clusters`, `40 ESXi hosts`, `200 VMs`, `80 LUNs`, `5 NSX Edges`, mixed build/KEV posture drift, and live fault injection) on `:44323` and point `pmvmware` at it over real HTTP PMAPI:

```bash
# Terminal 1: Start Mock pmproxy PMAPI simulator (domains 428/429/430 + /sim/* fault API)
python -m pmvmware_core.mock_pmproxy --port 44323 --tick-seconds 10

# Terminal 2: Start pmvmware in live PMAPI mode against the simulator
python -m pmvmware_core --serve fleet --port 8783 \
  --pmproxy-url http://127.0.0.1:44323 \
  --inventory-file fixtures/sim_inventory.json \
  --tick-seconds 10
```

Inject or clear faults live without restarting `pmvmware`:

```bash
# Inject vSAN congestion on PowerEdge R760 hosts or NSX Edge DPDK core pinning
curl -X POST http://127.0.0.1:44323/sim/fault -H "Content-Type: application/json" \
  -d '{"fault":"vsan_congestion","target":"cl-edc-vsan-01","sku":"PowerEdge R760"}'
curl -X POST http://127.0.0.1:44323/sim/fault/clear -H "Content-Type: application/json" -d '{}'
```

See [INSTALL.md](./INSTALL.md) for clean-clone installation, `pmproxy` wiring, simulator fault catalog, allowlist manifests, archive replay rules, and OS service packaging.
