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
  --allow-archive-dir /var/lib/pmvmware/archives \
  --archive-file /var/lib/pmvmware/archives/incident.jsonl
```

See [INSTALL.md](./INSTALL.md) for clean-clone installation, `pmproxy` wiring, allowlist manifests, archive replay rules, and OS service packaging.
