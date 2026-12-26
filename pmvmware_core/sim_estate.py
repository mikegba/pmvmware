"""Realistic multi-vCenter enterprise VMware + NSX estate simulator (40 hosts, 200 VMs, live faults).

Produces both unified snapshot dictionaries (for in-process replay and JSONL archive generation)
and wire-accurate PCP PMAPI JSON fetch payloads for NextGenPMDAs domains 428 (ESXi),
429 (vCenter), and 430 (NSX).
"""

from __future__ import annotations

import copy
import math
import random
import threading
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

ENTERPRISE_SCENARIOS: Tuple[str, ...] = (
    "nominal",
    "apd_cascade",
    "noisy_neighbor_cpu",
    "vsan_congestion",
    "nsx_dpdk_pin",
    "lockdown_and_shed",
    "multi_fault_storm",
)

FAULT_TYPES: Tuple[str, ...] = (
    "apd_cascade",
    "noisy_neighbor_cpu",
    "vsan_congestion",
    "nsx_dpdk_pin",
    "lockdown_and_shed",
    "mem_balloon_storm",
    "nic_drop_storm",
    "vcenter_cert_expiry",
    "host_disconnect",
    "stale_pmda",
)


@dataclass(frozen=True)
class _ClusterSpec:
    cluster_id: str
    vcenter_id: str
    site: str
    edge_id: str
    datastore_id: str
    datastore_type: str
    vsan_enabled: bool
    host_prefix: str
    host_start: int
    host_count: int


_CLUSTERS: Tuple[_ClusterSpec, ...] = (
    _ClusterSpec(
        cluster_id="cl-m2-core-01",
        vcenter_id="vc-prod-01.corp.local",
        site="M2",
        edge_id="edge-m2-01",
        datastore_id="ds-m2-pure-nvme-01",
        datastore_type="VMFS",
        vsan_enabled=False,
        host_prefix="esxi-m2",
        host_start=1,
        host_count=8,
    ),
    _ClusterSpec(
        cluster_id="cl-m2-app-02",
        vcenter_id="vc-prod-01.corp.local",
        site="M2",
        edge_id="edge-m2-02",
        datastore_id="ds-m2-pure-nvme-02",
        datastore_type="VMFS",
        vsan_enabled=False,
        host_prefix="esxi-m2",
        host_start=9,
        host_count=8,
    ),
    _ClusterSpec(
        cluster_id="cl-edc-vsan-01",
        vcenter_id="vc-prod-01.corp.local",
        site="EDC",
        edge_id="edge-edc-01",
        datastore_id="ds-edc-vsan-01",
        datastore_type="vsan",
        vsan_enabled=True,
        host_prefix="esxi-edc",
        host_start=1,
        host_count=8,
    ),
    _ClusterSpec(
        cluster_id="cl-edc-db-02",
        vcenter_id="vc-prod-01.corp.local",
        site="EDC",
        edge_id="edge-edc-02",
        datastore_id="ds-edc-pstore-01",
        datastore_type="VMFS",
        vsan_enabled=False,
        host_prefix="esxi-edc",
        host_start=9,
        host_count=8,
    ),
    _ClusterSpec(
        cluster_id="cl-gcve-dr-01",
        vcenter_id="vc-prod-02.corp.local",
        site="GCVE",
        edge_id="edge-gcve-01",
        datastore_id="ds-gcve-vsan-01",
        datastore_type="vsan",
        vsan_enabled=True,
        host_prefix="esxi-gcve",
        host_start=1,
        host_count=8,
    ),
)

_VM_ARCHETYPES: Tuple[Tuple[str, int, float, float], ...] = (
    ("payments-api", 4, 1.1, 140.0),
    ("core-banking", 8, 1.6, 220.0),
    ("batch-etl", 16, 2.2, 310.0),
    ("kafka-broker", 8, 1.4, 280.0),
    ("pg-primary", 8, 1.5, 260.0),
    ("redis-cache", 4, 0.8, 90.0),
    ("web-ingress", 4, 0.9, 75.0),
    ("auth-idp", 4, 1.0, 65.0),
    ("ora-rac", 16, 1.9, 340.0),
    ("reporting-bi", 8, 1.3, 180.0),
)

_SKUS_BY_CLUSTER: Dict[str, Tuple[str, str]] = {
    "cl-m2-core-01": ("PowerEdge R760", "ProLiant DL380 Gen11"),
    "cl-m2-app-02": ("UCS C240 M7", "PowerEdge R660"),
    "cl-edc-vsan-01": ("PowerEdge R760", "ProLiant DL380 Gen11"),
    "cl-edc-db-02": ("UCS C240 M7", "PowerEdge R760"),
    "cl-gcve-dr-01": ("PowerEdge R760", "PowerEdge R660"),
}

_DEFAULT_FAULT_TARGETS: Dict[str, str] = {
    "apd_cascade": "cl-m2-core-01",
    "noisy_neighbor_cpu": "esxi-m2-04.prod.local",
    "vsan_congestion": "cl-edc-vsan-01",
    "nsx_dpdk_pin": "edge-m2-01",
    "lockdown_and_shed": "cl-edc-vsan-01",
    "mem_balloon_storm": "esxi-m2-09.prod.local",
    "nic_drop_storm": "esxi-edc-09.prod.local",
    "vcenter_cert_expiry": "vc-prod-01.corp.local",
    "host_disconnect": "esxi-gcve-03.prod.local",
    "stale_pmda": "esxi-edc-12.prod.local",
}


@dataclass
class ActiveFault:
    fault: str
    target: str
    started_tick: int
    expires_tick: Optional[int] = None
    sku: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fault": self.fault,
            "target": self.target,
            "started_tick": self.started_tick,
            "expires_tick": self.expires_tick,
            "sku": self.sku,
        }


def _diurnal_factor(bucket_ts: int) -> float:
    """Smooth 24-hour diurnal load multiplier in [0.72, 1.28] peaking mid-afternoon."""
    secs_in_day = bucket_ts % 86400
    phase = (secs_in_day / 86400.0) * 2.0 * math.pi - (math.pi * 0.75)
    return 1.0 + 0.28 * math.sin(phase)


class EnterpriseEstateSimulator:
    """Thread-safe realistic 40-host / 200-VM VMware + NSX estate simulator with live fault injection."""

    def __init__(
        self,
        *,
        scenario: str = "nominal",
        seed: int = 2026,
        tick_seconds: int = 20,
        base_ts: int = 1798200000,
    ) -> None:
        if scenario not in ENTERPRISE_SCENARIOS:
            raise ValueError(f"Unknown scenario {scenario!r}; expected one of {ENTERPRISE_SCENARIOS}")
        self._lock = threading.Lock()
        self._seed = int(seed)
        self._rng = random.Random(self._seed)
        self._tick_seconds = max(1, int(tick_seconds))
        self._base_ts = (int(base_ts) // 20) * 20
        self._scenario = scenario
        self._tick = 0
        self._active_faults: Dict[str, ActiveFault] = {}
        self._shed_until_tick: Dict[str, int] = {}
        self._latest_snapshot: Dict[str, Any] = {}
        self._apply_scenario_defaults(scenario)
        self._latest_snapshot = self._generate_tick_locked()

    def _apply_scenario_defaults(self, scenario: str) -> None:
        self._active_faults.clear()
        self._shed_until_tick.clear()
        if scenario == "nominal":
            return
        if scenario == "multi_fault_storm":
            for fname in ("noisy_neighbor_cpu", "vsan_congestion", "nsx_dpdk_pin"):
                self._active_faults[fname] = ActiveFault(
                    fault=fname,
                    target=_DEFAULT_FAULT_TARGETS[fname],
                    started_tick=self._tick,
                    sku="PowerEdge R760" if fname == "vsan_congestion" else None,
                )
            return
        if scenario in _DEFAULT_FAULT_TARGETS:
            self._active_faults[scenario] = ActiveFault(
                fault=scenario,
                target=_DEFAULT_FAULT_TARGETS[scenario],
                started_tick=self._tick,
                sku="PowerEdge R760" if scenario == "vsan_congestion" else None,
            )

    @property
    def tick_seconds(self) -> int:
        return self._tick_seconds

    def status(self) -> Dict[str, Any]:
        with self._lock:
            snap = self._latest_snapshot
            return {
                "schema": "pmvmware.sim_status.v1",
                "scenario": self._scenario,
                "tick": self._tick,
                "bucket_ts": snap.get("bucket_ts"),
                "tick_seconds": self._tick_seconds,
                "seed": self._seed,
                "counts": {
                    "vcenters": 2,
                    "clusters": len(snap.get("clusters") or []),
                    "hosts": len(snap.get("hosts") or []),
                    "vms": len(snap.get("vms") or []),
                    "luns": len(snap.get("luns") or []),
                    "edges": len((snap.get("nsx") or {}).get("edges") or []),
                },
                "active_faults": [f.to_dict() for f in self._active_faults.values()],
                "available_faults": list(FAULT_TYPES),
                "available_scenarios": list(ENTERPRISE_SCENARIOS),
            }

    def set_scenario(self, scenario: str) -> Dict[str, Any]:
        if scenario not in ENTERPRISE_SCENARIOS:
            raise ValueError(f"Unknown scenario {scenario!r}; expected one of {ENTERPRISE_SCENARIOS}")
        with self._lock:
            self._scenario = scenario
            self._apply_scenario_defaults(scenario)
            self._latest_snapshot = self._generate_tick_locked()
        return self.status()

    def inject_fault(
        self,
        fault: str,
        *,
        target: Optional[str] = None,
        duration_ticks: Optional[int] = None,
        sku: Optional[str] = None,
    ) -> Dict[str, Any]:
        if fault not in FAULT_TYPES:
            raise ValueError(f"Unknown fault {fault!r}; expected one of {FAULT_TYPES}")
        resolved_target = (target or _DEFAULT_FAULT_TARGETS[fault]).strip()
        if not resolved_target or len(resolved_target) > 253:
            raise ValueError("Invalid fault target")
        if duration_ticks is not None and (int(duration_ticks) < 1 or int(duration_ticks) > 4320):
            raise ValueError("duration_ticks must be between 1 and 4320")
        with self._lock:
            exp = (self._tick + int(duration_ticks)) if duration_ticks is not None else None
            self._active_faults[fault] = ActiveFault(
                fault=fault,
                target=resolved_target,
                started_tick=self._tick,
                expires_tick=exp,
                sku=sku or ("PowerEdge R760" if fault == "vsan_congestion" else None),
            )
            self._latest_snapshot = self._generate_tick_locked()
        return self.status()

    def clear_fault(self, fault: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if fault is None or fault == "all":
                self._active_faults.clear()
                self._shed_until_tick.clear()
                self._scenario = "nominal"
            else:
                if fault not in FAULT_TYPES:
                    raise ValueError(f"Unknown fault {fault!r}")
                self._active_faults.pop(fault, None)
                if fault == "lockdown_and_shed":
                    self._shed_until_tick.clear()
            self._latest_snapshot = self._generate_tick_locked()
        return self.status()

    def reset(self, *, scenario: str = "nominal") -> Dict[str, Any]:
        if scenario not in ENTERPRISE_SCENARIOS:
            raise ValueError(f"Unknown scenario {scenario!r}")
        with self._lock:
            self._rng = random.Random(self._seed)
            self._tick = 0
            self._scenario = scenario
            self._apply_scenario_defaults(scenario)
            self._latest_snapshot = self._generate_tick_locked()
        return self.status()

    def current_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._latest_snapshot)

    def next_tick(self, steps: int = 1) -> Dict[str, Any]:
        n = max(1, min(1000, int(steps)))
        with self._lock:
            for _ in range(n):
                self._latest_snapshot = self._generate_tick_locked()
            return copy.deepcopy(self._latest_snapshot)

    def _fault(self, name: str) -> Optional[ActiveFault]:
        f = self._active_faults.get(name)
        if f is None:
            return None
        if f.expires_tick is not None and self._tick >= f.expires_tick:
            self._active_faults.pop(name, None)
            return None
        return f

    def _generate_tick_locked(self) -> Dict[str, Any]:
        t = self._tick
        self._tick += 1
        bucket_ts = self._base_ts + t * 20
        diurnal = _diurnal_factor(bucket_ts)

        apd_f = self._fault("apd_cascade")
        noisy_f = self._fault("noisy_neighbor_cpu")
        vsan_f = self._fault("vsan_congestion")
        dpdk_f = self._fault("nsx_dpdk_pin")
        shed_f = self._fault("lockdown_and_shed")
        balloon_f = self._fault("mem_balloon_storm")
        nic_f = self._fault("nic_drop_storm")
        cert_f = self._fault("vcenter_cert_expiry")
        disc_f = self._fault("host_disconnect")
        stale_f = self._fault("stale_pmda")

        vcenter_state: Dict[str, Dict[str, Any]] = {
            "vc-prod-01.corp.local": {
                "responding": 1,
                "poll_latency_sec": round(0.75 + self._rng.uniform(0.0, 0.25), 3),
                "snapshot_age_sec": round(4.0 + self._rng.uniform(0.0, 6.0), 1),
                "host_perf_shed": False,
                "cert_expiry_days": 142,
                "active_alarms_red": 0,
            },
            "vc-prod-02.corp.local": {
                "responding": 1,
                "poll_latency_sec": round(0.55 + self._rng.uniform(0.0, 0.20), 3),
                "snapshot_age_sec": round(3.0 + self._rng.uniform(0.0, 5.0), 1),
                "host_perf_shed": False,
                "cert_expiry_days": 188,
                "active_alarms_red": 0,
            },
        }

        if cert_f is not None:
            vc_key = cert_f.target if cert_f.target in vcenter_state else "vc-prod-01.corp.local"
            vcenter_state[vc_key]["cert_expiry_days"] = 12
            vcenter_state[vc_key]["active_alarms_red"] = 4

        if shed_f is not None:
            vc_key = "vc-prod-01.corp.local"
            if vc_key not in self._shed_until_tick:
                # First tick trips 2.85s poll latency -> fixed 300s (15 ticks) host QueryPerf shed
                vcenter_state[vc_key]["poll_latency_sec"] = 2.85
                self._shed_until_tick[vc_key] = t + 15
            elif t < self._shed_until_tick[vc_key]:
                vcenter_state[vc_key]["host_perf_shed"] = True
                vcenter_state[vc_key]["poll_latency_sec"] = 0.94
            else:
                self._shed_until_tick.pop(vc_key, None)

        if apd_f is not None:
            vcenter_state["vc-prod-01.corp.local"]["active_alarms_red"] += 3

        hosts: List[Dict[str, Any]] = []
        clusters: List[Dict[str, Any]] = []
        datastores: List[Dict[str, Any]] = []
        luns: List[Dict[str, Any]] = []
        vms: List[Dict[str, Any]] = []
        nsx_nodes: Dict[str, Dict[str, Any]] = {}
        nsx_edges: List[Dict[str, Any]] = []
        bgp_neighbors: Dict[str, Dict[str, Any]] = {}

        total_bfd_up = 0
        total_bfd_down = 0

        for c_idx, spec in enumerate(_CLUSTERS):
            vc_info = vcenter_state[spec.vcenter_id]
            sku_a, sku_b = _SKUS_BY_CLUSTER[spec.cluster_id]
            apd_on_cluster = apd_f is not None and apd_f.target.lower() in (
                spec.cluster_id.lower(),
                spec.datastore_id.lower(),
            )
            vsan_on_cluster = vsan_f is not None and vsan_f.target.lower() == spec.cluster_id.lower()
            dpdk_on_edge = dpdk_f is not None and dpdk_f.target.lower() in (
                spec.edge_id.lower(),
                spec.cluster_id.lower(),
            )
            shed_on_cluster = shed_f is not None and shed_f.target.lower() == spec.cluster_id.lower()

            cluster_vsan_cong = 0
            cluster_isolated = 0

            for offset in range(spec.host_count):
                h_num = spec.host_start + offset
                fqdn = f"{spec.host_prefix}-{h_num:02d}.prod.local"
                sku = sku_a if offset < 4 else sku_b

                # Realistic mixed ESXi build currency exercising all 6 Posture Lenses
                if spec.cluster_id == "cl-gcve-dr-01" and offset >= 6:
                    build = "21424296"  # ESXi 7.0 U3l (End of life + VMSA-2024-0006/0013)
                elif spec.cluster_id == "cl-edc-db-02" and offset >= 5:
                    build = "23305546"  # ESXi 8.0 U2b (Lagging + VMSA-2024-0013)
                elif offset < 5:
                    build = "24280767"  # ESXi 8.0 U3b (Current, Patched)
                else:
                    build = "23794027"  # ESXi 8.0 U3 (Current, Patched)

                maint = fqdn == "esxi-m2-08.prod.local"
                lockdown = True
                # Baseline 2 Lockdown-only hosts (no direct 428) + 4 hosts during lockdown_and_shed fault
                esxi_direct = fqdn not in ("esxi-edc-07.prod.local", "esxi-edc-08.prod.local")
                if shed_on_cluster and offset < 4:
                    esxi_direct = False
                ssh_enabled = fqdn == "esxi-gcve-08.prod.local"
                conn_state = "connected"
                esxi_responding = 1
                ha_fdm = 0 if offset == 0 else 1
                snap_age = round(5.0 + self._rng.uniform(0.0, 7.0), 1)
                consec_fail = 0

                if disc_f is not None and disc_f.target.lower() == fqdn.lower():
                    conn_state = "notResponding"
                    esxi_responding = 0
                    ha_fdm = 5
                    cluster_isolated += 1

                if stale_f is not None and stale_f.target.lower() == fqdn.lower():
                    snap_age = 185.0
                    consec_fail = 4

                jitter = self._rng.uniform(-1.4, 1.4)
                wave = math.sin((t + offset + c_idx * 1.7) * 0.35) * 2.2
                cpu_usage = round(max(8.0, min(95.0, (34.0 + offset * 2.3) * diurnal + wave + jitter)), 2)
                cpu_ready: Optional[float] = round(max(0.2, 1.3 * diurnal + abs(wave) * 0.35 + self._rng.uniform(0.0, 0.5)), 2)
                cpu_costop: Optional[float] = round(max(0.05, 0.25 + abs(wave) * 0.08), 2)
                cpu_maxlim = 0.0
                mem_usage = round(max(20.0, min(96.0, 52.0 + offset * 1.8 + jitter * 0.8)), 2)
                mem_balloon_pct = round(max(0.0, 0.3 + self._rng.uniform(0.0, 0.4)), 2)
                mem_swapin_bps = 0.0
                mem_state = 0  # High

                lun_gavg = round(max(0.8, 2.6 * diurnal + abs(wave) * 0.4 + self._rng.uniform(0.0, 0.6)), 2)
                lun_iops = round(260.0 * diurnal + offset * 22.0 + self._rng.uniform(-15.0, 20.0), 1)
                paths_active = 4
                paths_dead = 0
                ds_accessible = 1
                vsan_cong = int(max(0, round(3 + abs(wave)))) if spec.vsan_enabled else 0
                vsan_lat = round(2.1 + abs(wave) * 0.3, 2) if spec.vsan_enabled else 0.0

                nic0_up, nic1_up = 1, 1
                nic0_drx, nic0_dtx = 0.0, 0.0

                if noisy_f is not None and noisy_f.target.lower() == fqdn.lower():
                    cpu_ready = round(18.8 + self._rng.uniform(0.0, 2.4), 2)
                    cpu_costop = round(6.1 + self._rng.uniform(0.0, 1.1), 2)
                    cpu_maxlim = 2.1
                    cpu_usage = round(min(97.0, 81.0 + self._rng.uniform(0.0, 6.0)), 2)

                if balloon_f is not None and balloon_f.target.lower() == fqdn.lower():
                    mem_usage = 94.8
                    mem_balloon_pct = 28.4
                    mem_swapin_bps = 4_404_019.0  # ~4.2 MiB/s
                    mem_state = 2  # Hard

                if nic_f is not None and nic_f.target.lower() == fqdn.lower():
                    nic1_up = 0
                    nic0_drx = round(165.0 + self._rng.uniform(0.0, 35.0), 1)
                    nic0_dtx = round(42.0 + self._rng.uniform(0.0, 15.0), 1)

                if apd_on_cluster and offset < 2:
                    paths_active = 0
                    paths_dead = 2
                    lun_iops = 0.0
                    lun_gavg = 86.5
                    ds_accessible = 0
                    cluster_isolated += 1

                if vsan_on_cluster and (vsan_f.sku is None or sku == vsan_f.sku) and offset < 3:
                    vsan_cong = 92
                    vsan_lat = round(42.5 + self._rng.uniform(0.0, 5.0), 2)
                    lun_gavg = vsan_lat

                if vc_info["host_perf_shed"] and not esxi_direct:
                    cpu_ready = None
                    cpu_costop = None

                cluster_vsan_cong = max(cluster_vsan_cong, vsan_cong)

                tn_id = f"tn-{fqdn.split('.', 1)[0]}"
                tn_degraded = (dpdk_on_edge and offset < 4) or (nic1_up == 0) or (esxi_responding == 0)
                host_bfd_up = 1 if tn_degraded else 2
                host_bfd_down = 1 if tn_degraded else 0
                total_bfd_up += host_bfd_up
                total_bfd_down += host_bfd_down

                nsx_nodes[tn_id] = {
                    "host_fqdn": fqdn,
                    "compute_collection_id": f"{spec.vcenter_id}:{spec.cluster_id}",
                    "status_label": "DOWN" if esxi_responding == 0 else ("DEGRADED" if tn_degraded else "UP"),
                    "pnic_up_count": nic0_up + nic1_up,
                    "bfd_sessions_up": host_bfd_up,
                    "bfd_sessions_down": host_bfd_down,
                }

                pcpu_vals = [
                    round(max(2.0, min(99.5, cpu_usage + ((i % 4) - 1.5) * 4.2 + self._rng.uniform(-1.5, 1.5))), 1)
                    for i in range(8)
                ]
                numa_vals = [
                    round(max(78.0, min(99.5, 96.8 - (8.5 if noisy_f and noisy_f.target.lower() == fqdn.lower() else 0.0))), 1),
                    round(max(76.0, min(99.5, 95.9 - (6.0 if balloon_f and balloon_f.target.lower() == fqdn.lower() else 0.0))), 1),
                ]
                nics = [
                    {
                        "nic": "vmnic0",
                        "link_up": nic0_up,
                        "link_speed_mbps": 25000,
                        "dropped_rx": nic0_drx,
                        "dropped_tx": nic0_dtx,
                    },
                    {
                        "nic": "vmnic1",
                        "link_up": nic1_up,
                        "link_speed_mbps": 25000,
                        "dropped_rx": 0.0,
                        "dropped_tx": 0.0,
                    },
                ]

                host_entry: Dict[str, Any] = {
                    "entity_id": f"{spec.vcenter_id}::{fqdn}",
                    "esxi_host": fqdn,
                    "cluster_id": spec.cluster_id,
                    "vcenter_id": spec.vcenter_id,
                    "datastore_id": spec.datastore_id,
                    "nsx_tn_id": tn_id,
                    "nsx_edge": spec.edge_id,
                    "uplink": "vmnic0" if offset % 2 == 0 else "vmnic1",
                    "hardware_sku": sku,
                    "esxi_build": build,
                    "site": spec.site,
                    "connection_state": conn_state,
                    "maintenance_mode": maint,
                    "esxi_responding": esxi_responding,
                    "esxi_direct_available": esxi_direct,
                    "lockdown_mode": lockdown,
                    "ssh_enabled": ssh_enabled,
                    "ha_fdm_state": ha_fdm,
                    "snapshot_age_sec": snap_age,
                    "poll_consecutive_failures": consec_fail,
                    "host_perf_shed": bool(vc_info["host_perf_shed"]),
                    "cpu_usage_pct": cpu_usage,
                    "cpu_ready_pct": cpu_ready,
                    "cpu_costop_pct": cpu_costop,
                    "cpu_maxlimited_pct": cpu_maxlim,
                    "mem_usage_pct": mem_usage,
                    "mem_balloon_pct": mem_balloon_pct,
                    "mem_swapin_rate_bps": mem_swapin_bps,
                    "host_memory_state": mem_state,
                    "storage_gavg_ms": lun_gavg,
                    "storage_total_iops": lun_iops,
                    "paths_active": paths_active,
                    "paths_dead": paths_dead,
                    "datastore_accessible": ds_accessible,
                    "datastore_free_pct": round(36.0 - c_idx * 2.5, 1),
                    "vsan_congestion_max": vsan_cong,
                    "vsan_client_latency_ms": vsan_lat,
                    "bfd_tunnels_up": host_bfd_up,
                    "bfd_tunnels_down": host_bfd_down,
                    "edge_dpdk_max_core_pct": 99.2 if dpdk_on_edge else round(21.0 + c_idx * 1.8, 1),
                    "bgp_peers_down": 1 if dpdk_on_edge else 0,
                    "active_uplink_down": nic1_up == 0,
                    "net_drops_per_sec": nic0_drx + nic0_dtx,
                    "pcpu_utilization": pcpu_vals,
                    "numa_local_mem_pct": numa_vals,
                    "nics": nics,
                }
                hosts.append(host_entry)

                # Two LUNs per host: primary active production LUN + idle probe LUN (< 10 IOPS)
                luns.append(
                    {
                        "lun_id": f"naa.60002ac0000{c_idx:02d}{h_num:03d}0001",
                        "esxi_host": fqdn,
                        "cluster_id": spec.cluster_id,
                        "davg_read_ms": round(lun_gavg * 0.88, 2),
                        "davg_write_ms": round(lun_gavg * 0.92, 2),
                        "kavg_read_ms": round(lun_gavg * 0.08, 2),
                        "kavg_write_ms": round(lun_gavg * 0.08, 2),
                        "qavg_read_ms": round(lun_gavg * 0.04, 2),
                        "qavg_write_ms": round(lun_gavg * 0.04, 2),
                        "gavg_read_ms": lun_gavg,
                        "gavg_write_ms": round(lun_gavg * 1.04, 2),
                        "read_iops": round(lun_iops * 0.62, 1),
                        "write_iops": round(lun_iops * 0.38, 1),
                        "queue_depth": 0.0 if paths_active == 0 else round(6.0 + offset * 0.8, 1),
                        "paths_active": paths_active,
                        "paths_dead": paths_dead,
                    }
                )
                luns.append(
                    {
                        "lun_id": f"naa.60002ac0000{c_idx:02d}{h_num:03d}9999-idle",
                        "esxi_host": fqdn,
                        "cluster_id": spec.cluster_id,
                        "davg_read_ms": 34.0,
                        "davg_write_ms": 0.0,
                        "kavg_read_ms": 0.2,
                        "kavg_write_ms": 0.0,
                        "qavg_read_ms": 0.0,
                        "qavg_write_ms": 0.0,
                        "gavg_read_ms": 34.2,
                        "gavg_write_ms": 0.0,
                        "read_iops": 2.0,
                        "write_iops": 1.0,
                        "queue_depth": 1.0,
                        "paths_active": 4,
                        "paths_dead": 0,
                    }
                )

                # 5 realistic VMs per host (200 VMs total across 40 hosts)
                for vm_slot in range(5):
                    arch_name, vcpus, base_ready, base_iops = _VM_ARCHETYPES[(offset * 5 + vm_slot + c_idx) % len(_VM_ARCHETYPES)]
                    vm_id = f"vm-{c_idx + 1}{h_num:02d}{vm_slot + 1}"
                    vm_name = f"vm-{spec.site.lower()}-{arch_name}-{h_num:02d}-{vm_slot + 1}"
                    v_ready = round(max(0.2, base_ready * diurnal + self._rng.uniform(-0.2, 0.4)), 2)
                    v_costop = round(max(0.05, 0.22 + (0.15 if vcpus >= 8 else 0.0)), 2)
                    v_maxlim = 0.0
                    v_swapin = 0.0
                    v_riops = round(max(5.0, base_iops * 0.55 * diurnal + self._rng.uniform(-10.0, 15.0)), 1)
                    v_wiops = round(max(5.0, base_iops * 0.45 * diurnal + self._rng.uniform(-10.0, 15.0)), 1)
                    v_rxdrop = 0.0
                    v_txdrop = 0.0
                    v_scnt = 0
                    v_sage = 0

                    # Inject realistic noisy-neighbor culprit on slot 2 (16-vCPU batch) & victim on slot 0
                    if noisy_f is not None and noisy_f.target.lower() == fqdn.lower():
                        if vm_slot == 2:
                            vm_name = f"vm-batch-etl-culprit-{h_num:02d}"
                            vcpus = 16
                            v_ready = round(19.5 + self._rng.uniform(0.0, 2.0), 2)
                            v_costop = round(6.8 + self._rng.uniform(0.0, 0.9), 2)
                            v_maxlim = 2.0
                            v_wiops = 2450.0
                            v_scnt = 2
                            v_sage = 310_000
                        elif vm_slot == 0:
                            v_ready = round(11.4 + self._rng.uniform(0.0, 1.5), 2)

                    if balloon_f is not None and balloon_f.target.lower() == fqdn.lower() and vm_slot < 2:
                        v_swapin = 2_202_009.0  # ~2.1 MiB/s per heavy VM

                    if nic_f is not None and nic_f.target.lower() == fqdn.lower() and vm_slot == 0:
                        v_rxdrop = 95.0
                        v_txdrop = 24.0

                    vms.append(
                        {
                            "vm_id": vm_id,
                            "vm_name": vm_name,
                            "esxi_host": fqdn,
                            "cluster_id": spec.cluster_id,
                            "vcpus": vcpus,
                            "cpu_ready_pct": v_ready,
                            "cpu_costop_pct": v_costop,
                            "cpu_maxlimited_pct": v_maxlim,
                            "mem_swapin_rate_bps": v_swapin,
                            "storage_read_iops": v_riops,
                            "storage_write_iops": v_wiops,
                            "net_rx_dropped": v_rxdrop,
                            "net_tx_dropped": v_txdrop,
                            "snapshot_count": v_scnt,
                            "snapshot_oldest_age_seconds": v_sage,
                            "datastore": spec.datastore_id,
                        }
                    )

            datastores.append(
                {
                    "datastore_id": spec.datastore_id,
                    "cluster_id": spec.cluster_id,
                    "vcenter_id": spec.vcenter_id,
                    "type": spec.datastore_type,
                    "accessible": 0 if apd_on_cluster else 1,
                    "capacity_bytes": 64 * 1024**4,
                    "free_bytes": int((64 * (0.36 - c_idx * 0.025)) * 1024**4),
                    "free_pct": round(36.0 - c_idx * 2.5, 1),
                }
            )

            clusters.append(
                {
                    "cluster_id": spec.cluster_id,
                    "vcenter_id": spec.vcenter_id,
                    "ha_enabled": True,
                    "ha_failover_deficit": 1 if (apd_on_cluster or cluster_isolated > 0) else 0,
                    "ha_isolated_hosts": cluster_isolated,
                    "ha_heartbeat_datastores": 2,
                    "drs_enabled": True,
                    "drs_score_pct": round(61.0 if apd_on_cluster else (73.0 if vsan_on_cluster else 91.5 - c_idx * 0.8), 1),
                    "drs_active_vmotions": 4 if (noisy_f is not None and spec.cluster_id == "cl-m2-core-01") else (1 if t % 3 == 0 else 0),
                    "vsan_enabled": spec.vsan_enabled,
                    "vsan_health_status": "red" if vsan_on_cluster else "green",
                    "vsan_resync_objects": 58 if vsan_on_cluster else 0,
                    "vsan_resync_eta_sec": 2100 if vsan_on_cluster else 0,
                    "vsan_congestion_max": cluster_vsan_cong,
                }
            )

            nsx_edges.append(
                {
                    "edge_id": spec.edge_id,
                    "cluster_id": spec.cluster_id,
                    "cpu_max_core_pct": round(99.2 if dpdk_on_edge else (20.0 + c_idx * 2.1 + abs(math.sin(t * 0.3)) * 3.0), 1),
                    "cpu_avg_core_pct": round(24.5 if dpdk_on_edge else (13.0 + c_idx * 1.3), 1),
                    "service_cpu_pct": round(16.0 + c_idx * 1.1, 1),
                    "mem_used_pct": round(42.0 + c_idx * 1.9, 1),
                    "ha_state": "ACTIVE",
                }
            )

            peer_a = f"{spec.edge_id}-tor-a"
            peer_b = f"{spec.edge_id}-tor-b"
            bgp_neighbors[peer_a] = {"established": 0 if dpdk_on_edge else 1, "state": "ACTIVE" if dpdk_on_edge else "ESTABLISHED"}
            bgp_neighbors[peer_b] = {"established": 1, "state": "ESTABLISHED"}

        bgp_peers_down = sum(1 for b in bgp_neighbors.values() if b["established"] == 0)
        vc1 = vcenter_state["vc-prod-01.corp.local"]
        vc2 = vcenter_state["vc-prod-02.corp.local"]

        return {
            "bucket_ts": bucket_ts,
            "tick": t,
            "scenario": self._scenario,
            "vcenter_responding": 1 if (vc1["responding"] and vc2["responding"]) else 0,
            "vcenter_poll_latency_sec": max(vc1["poll_latency_sec"], vc2["poll_latency_sec"]),
            "vcenter_snapshot_age_sec": max(vc1["snapshot_age_sec"], vc2["snapshot_age_sec"]),
            "host_perf_shed": bool(vc1["host_perf_shed"] or vc2["host_perf_shed"]),
            "cert_expiry_days": min(vc1["cert_expiry_days"], vc2["cert_expiry_days"]),
            "active_alarms_red": vc1["active_alarms_red"] + vc2["active_alarms_red"],
            "vcenters": vcenter_state,
            "nsx": {
                "control_plane_status": "DEGRADED" if (dpdk_f is not None or total_bfd_down > 2) else "STABLE",
                "bfd_tunnels_up": total_bfd_up,
                "bfd_tunnels_down": total_bfd_down,
                "bgp_peers_down": bgp_peers_down,
                "bgp_neighbors": bgp_neighbors,
                "edges": nsx_edges,
                "transport_nodes": nsx_nodes,
            },
            "clusters": clusters,
            "hosts": hosts,
            "datastores": datastores,
            "luns": luns,
            "vms": vms,
        }

    def build_inventory_manifest(self) -> Dict[str, Any]:
        """Emit a pmfleet.inventory.v1 JSON manifest wiring 2 vCenters, 1 NSX Manager, and 40 ESXi hosts."""
        snap = self.current_snapshot()
        hosts_by_cluster: Dict[str, List[Dict[str, Any]]] = {}
        for h in snap["hosts"]:
            hosts_by_cluster.setdefault(h["cluster_id"], []).append(h)

        # Direct 428 background-polled flagship hosts (3 hosts so /esx has live data immediately);
        # remaining non-lockdown hosts are registered as role="esxi_ondemand" (allowlisted for drill-down).
        direct_bg_hosts = {
            "esxi-m2-04.prod.local",
            "esxi-edc-01.prod.local",
            "esxi-gcve-01.prod.local",
        }
        baseline_lockdown_only = {
            "esxi-edc-07.prod.local",
            "esxi-edc-08.prod.local",
        }

        targets: List[Dict[str, Any]] = []
        for vc_id in ("vc-prod-01.corp.local", "vc-prod-02.corp.local"):
            vc_children: List[Dict[str, Any]] = []
            for spec in _CLUSTERS:
                if spec.vcenter_id != vc_id:
                    continue
                cl_children: List[Dict[str, Any]] = []
                for h in hosts_by_cluster.get(spec.cluster_id, []):
                    fqdn = h["esxi_host"]
                    if fqdn in baseline_lockdown_only:
                        # Omitted from direct 428 allowlist -> Lockdown-limited in Dark-Host accounting
                        continue
                    cl_children.append(
                        {
                            "pmcd_host": fqdn,
                            "role": "esxi" if fqdn in direct_bg_hosts else "esxi_ondemand",
                            "tags": {
                                "vcenter_id": vc_id,
                                "cluster_id": spec.cluster_id,
                                "site": spec.site,
                                "datastore_id": spec.datastore_id,
                                "nsx_tn_id": h["nsx_tn_id"],
                                "nsx_edge": spec.edge_id,
                                "uplink": h["uplink"],
                                "hardware_sku": h["hardware_sku"],
                                "esxi_build": h["esxi_build"],
                            },
                        }
                    )
                vc_children.append(
                    {
                        "pmcd_host": spec.cluster_id,
                        "role": "cluster",
                        "tags": {
                            "vcenter_id": vc_id,
                            "cluster_id": spec.cluster_id,
                            "site": spec.site,
                            "datastore_id": spec.datastore_id,
                            "nsx_edge": spec.edge_id,
                        },
                        "children": cl_children,
                    }
                )
            targets.append(
                {
                    "pmcd_host": vc_id,
                    "role": "vcenter",
                    "tags": {"vcenter_id": vc_id},
                    "children": vc_children,
                }
            )

        targets.append(
            {
                "pmcd_host": "nsx-mgr-01.corp.local",
                "role": "nsx",
                "tags": {"nsx_manager": "nsx-mgr-01.corp.local"},
            }
        )

        return {
            "schema": "pmfleet.inventory.v1",
            "description": "Simulated enterprise VMware + NSX estate (2 vCenters, 5 clusters, 40 ESXi hosts, 200 VMs)",
            "targets": targets,
        }

    def is_known_hostspec(self, hostspec: str) -> bool:
        """Return True iff hostspec maps to a simulated vCenter, NSX Manager, or ESXi host."""
        bare = hostspec.strip().lower()
        if ":" in bare and not bare.endswith("]"):
            bare = bare.rsplit(":", 1)[0]
        with self._lock:
            snap = self._latest_snapshot
            if bare in (snap.get("vcenters") or {}):
                return True
            if bare == "nsx-mgr-01.corp.local":
                return True
            return any(str(h.get("esxi_host", "")).lower() == bare for h in (snap.get("hosts") or ()))

    def pmapi_metrics_for_hostspec(
        self,
        hostspec: str,
        requested_names: Sequence[str],
    ) -> Tuple[int, Dict[str, Any]]:
        """Serialize current estate state into a PCP PMAPI /pmapi/fetch response for hostspec."""
        bare = hostspec.strip().lower()
        if ":" in bare and not bare.endswith("]"):
            bare = bare.rsplit(":", 1)[0]

        snap = self.current_snapshot()
        ts_sec = int(snap["bucket_ts"])
        metric_values: Dict[str, Any] = {}

        if bare in snap.get("vcenters", {}):
            metric_values = self._build_vcenter_pmapi_map(bare, snap)
        elif bare.startswith("nsx-"):
            metric_values = self._build_nsx_pmapi_map(snap)
        else:
            host_rec = next((h for h in snap["hosts"] if h["esxi_host"].lower() == bare), None)
            if host_rec is None:
                return 404, {"message": f"Unknown simulated hostspec: {hostspec}"}
            if not host_rec.get("esxi_direct_available", True):
                return 503, {"message": f"ESXi direct polling disabled (Lockdown Mode) for {bare}"}
            metric_values = self._build_esxi_pmapi_map(host_rec, snap)

        values: List[Dict[str, Any]] = []
        for idx, name in enumerate(requested_names):
            if name not in metric_values:
                continue
            val = metric_values[name]
            if isinstance(val, dict):
                instances = [
                    {"instance": inst_i, "name": str(k), "value": v}
                    for inst_i, (k, v) in enumerate(sorted(val.items()))
                    if v is not None
                ]
            else:
                instances = [] if val is None else [{"instance": None, "value": val}]
            values.append({"pmid": f"428.10.{idx}", "name": name, "instances": instances})

        return 200, {"timestamp": {"s": ts_sec, "us": 0}, "values": values}

    @staticmethod
    def _build_vcenter_pmapi_map(vc_id: str, snap: Mapping[str, Any]) -> Dict[str, Any]:
        vc = snap["vcenters"][vc_id]
        vc_hosts = [h for h in snap["hosts"] if h["vcenter_id"].lower() == vc_id]
        vc_clusters = [c for c in snap["clusters"] if c["vcenter_id"].lower() == vc_id]
        vc_ds = [d for d in snap["datastores"] if d.get("vcenter_id", "").lower() == vc_id]

        m: Dict[str, Any] = {
            "nextgen_vmware_vcenter.api.responding": vc["responding"],
            "nextgen_vmware_vcenter.poll.snapshot_age_sec": vc["snapshot_age_sec"],
            "nextgen_vmware_vcenter.poll.latency_sec": vc["poll_latency_sec"],
            "nextgen_vmware_vcenter.poll.consecutive_failures": 0,
            "nextgen_vmware_vcenter.poll.host_perf_shed": 1 if vc["host_perf_shed"] else 0,
            "nextgen_vmware_vcenter.inventory.clusters.indom_truncated": 0,
            "nextgen_vmware_vcenter.posture.cert_expiry_days": vc["cert_expiry_days"],
            "nextgen_vmware_vcenter.posture.active_alarms_red": vc["active_alarms_red"],
            "nextgen_vmware_vcenter.cluster.hosts.total": {c["cluster_id"]: 8 for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.hosts.effective": {
                c["cluster_id"]: sum(
                    1
                    for h in vc_hosts
                    if h["cluster_id"] == c["cluster_id"] and not h["maintenance_mode"] and h["connection_state"] == "connected"
                )
                for c in vc_clusters
            },
            "nextgen_vmware_vcenter.cluster.cpu.total_mhz": {c["cluster_id"]: 640_000 for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.cpu.usage_mhz": {c["cluster_id"]: 310_000 for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.mem.total_bytes": {c["cluster_id"]: 4 * 1024**4 for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.mem.usage_bytes": {c["cluster_id"]: int(2.3 * 1024**4) for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.ha.enabled": {c["cluster_id"]: 1 if c["ha_enabled"] else 0 for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.ha.failover_deficit": {c["cluster_id"]: c["ha_failover_deficit"] for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.ha.heartbeat_datastores": {c["cluster_id"]: c["ha_heartbeat_datastores"] for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.ha.isolated_hosts": {c["cluster_id"]: c["ha_isolated_hosts"] for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.drs.enabled": {c["cluster_id"]: 1 if c["drs_enabled"] else 0 for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.drs.score_pct": {c["cluster_id"]: c["drs_score_pct"] for c in vc_clusters},
            "nextgen_vmware_vcenter.cluster.drs.vmotion.active": {c["cluster_id"]: c["drs_active_vmotions"] for c in vc_clusters},
            "nextgen_vmware_vcenter.datastore.accessible": {d["datastore_id"]: d["accessible"] for d in vc_ds},
            "nextgen_vmware_vcenter.datastore.capacity_bytes": {d["datastore_id"]: d["capacity_bytes"] for d in vc_ds},
            "nextgen_vmware_vcenter.datastore.free_bytes": {d["datastore_id"]: d["free_bytes"] for d in vc_ds},
            "nextgen_vmware_vcenter.vsan.cluster.enabled": {c["cluster_id"]: 1 if c["vsan_enabled"] else 0 for c in vc_clusters},
            "nextgen_vmware_vcenter.vsan.cluster.health_status": {c["cluster_id"]: c["vsan_health_status"] for c in vc_clusters},
            "nextgen_vmware_vcenter.vsan.cluster.resync.objects": {c["cluster_id"]: c["vsan_resync_objects"] for c in vc_clusters},
            "nextgen_vmware_vcenter.vsan.cluster.resync.eta_sec": {c["cluster_id"]: c["vsan_resync_eta_sec"] for c in vc_clusters},
            "nextgen_vmware_vcenter.vsan.cluster.dom_client.read_iops": {c["cluster_id"]: 1800.0 for c in vc_clusters if c["vsan_enabled"]},
            "nextgen_vmware_vcenter.vsan.cluster.dom_client.write_iops": {c["cluster_id"]: 1200.0 for c in vc_clusters if c["vsan_enabled"]},
            "nextgen_vmware_vcenter.vsan.cluster.dom_client.read_latency_ms": {
                c["cluster_id"]: 42.5 if c["vsan_congestion_max"] >= 80 else 2.2 for c in vc_clusters if c["vsan_enabled"]
            },
            "nextgen_vmware_vcenter.vsan.cluster.dom_client.write_latency_ms": {
                c["cluster_id"]: 46.0 if c["vsan_congestion_max"] >= 80 else 2.8 for c in vc_clusters if c["vsan_enabled"]
            },
            "nextgen_vmware_vcenter.vsan.host.congestion.mem": {h["esxi_host"]: h["vsan_congestion_max"] for h in vc_hosts},
            "nextgen_vmware_vcenter.vsan.host.congestion.slab": {h["esxi_host"]: max(0, h["vsan_congestion_max"] - 5) for h in vc_hosts},
            "nextgen_vmware_vcenter.vsan.host.congestion.ssd": {h["esxi_host"]: h["vsan_congestion_max"] for h in vc_hosts},
            "nextgen_vmware_vcenter.vsan.host.congestion.log": {h["esxi_host"]: max(0, h["vsan_congestion_max"] - 8) for h in vc_hosts},
            "nextgen_vmware_vcenter.vsan.host.congestion.comp": {h["esxi_host"]: max(0, h["vsan_congestion_max"] - 10) for h in vc_hosts},
            "nextgen_vmware_vcenter.host.cpu.usage_percent": {h["esxi_host"]: h["cpu_usage_pct"] for h in vc_hosts},
            "nextgen_vmware_vcenter.host.cpu.ready_pct": {
                h["esxi_host"]: h["cpu_ready_pct"] for h in vc_hosts if h["cpu_ready_pct"] is not None
            },
            "nextgen_vmware_vcenter.host.cpu.costop_pct": {
                h["esxi_host"]: h["cpu_costop_pct"] for h in vc_hosts if h["cpu_costop_pct"] is not None
            },
            "nextgen_vmware_vcenter.host.mem.usage_percent": {h["esxi_host"]: h["mem_usage_pct"] for h in vc_hosts},
            "nextgen_vmware_vcenter.host.connection_state": {h["esxi_host"]: h["connection_state"] for h in vc_hosts},
            "nextgen_vmware_vcenter.host.maintenance_mode": {h["esxi_host"]: 1 if h["maintenance_mode"] else 0 for h in vc_hosts},
            "nextgen_vmware_vcenter.host.ha_fdm_state": {h["esxi_host"]: h["ha_fdm_state"] for h in vc_hosts},
            "nextgen_vmware_vcenter.host.hardware.sku": {h["esxi_host"]: h["hardware_sku"] for h in vc_hosts},
            "nextgen_vmware_vcenter.host.build": {h["esxi_host"]: h["esxi_build"] for h in vc_hosts},
            "nextgen_vmware_vcenter.host.cluster": {h["esxi_host"]: h["cluster_id"] for h in vc_hosts},
        }
        return m

    @staticmethod
    def _build_nsx_pmapi_map(snap: Mapping[str, Any]) -> Dict[str, Any]:
        nsx = snap["nsx"]
        tns = nsx.get("transport_nodes") or {}
        edges = nsx.get("edges") or []
        bgp = nsx.get("bgp_neighbors") or {}
        cp_label = str(nsx.get("control_plane_status") or "STABLE")
        cp_enum = {"STABLE": 0, "DEGRADED": 1, "UNSTABLE": 2}.get(cp_label, 3)

        return {
            "nextgen_vmware_nsx.api.responding": 1,
            "nextgen_vmware_nsx.poll.snapshot_age_sec": 6.0,
            "nextgen_vmware_nsx.poll.latency_sec": 0.42,
            "nextgen_vmware_nsx.poll.consecutive_failures": 0,
            "nextgen_vmware_nsx.cluster.control_plane.status": cp_enum,
            "nextgen_vmware_nsx.cluster.control_plane.status_label": cp_label,
            "nextgen_vmware_nsx.cluster.mgmt.nodes_online": 3,
            "nextgen_vmware_nsx.cluster.ccp.nodes_up": 3,
            "nextgen_vmware_nsx.fabric.transport_nodes.up": sum(1 for v in tns.values() if v["status_label"] == "UP"),
            "nextgen_vmware_nsx.fabric.transport_nodes.degraded": sum(1 for v in tns.values() if v["status_label"] == "DEGRADED"),
            "nextgen_vmware_nsx.fabric.transport_nodes.down": sum(1 for v in tns.values() if v["status_label"] == "DOWN"),
            "nextgen_vmware_nsx.fabric.bfd.tunnels_up": nsx.get("bfd_tunnels_up", 0),
            "nextgen_vmware_nsx.fabric.bfd.tunnels_down": nsx.get("bfd_tunnels_down", 0),
            "nextgen_vmware_nsx.transport_node.status_label": {k: v["status_label"] for k, v in tns.items()},
            "nextgen_vmware_nsx.transport_node.pnic_up_count": {k: v["pnic_up_count"] for k, v in tns.items()},
            "nextgen_vmware_nsx.transport_node.bfd.sessions_up": {k: v["bfd_sessions_up"] for k, v in tns.items()},
            "nextgen_vmware_nsx.transport_node.bfd.sessions_down": {k: v["bfd_sessions_down"] for k, v in tns.items()},
            "nextgen_vmware_nsx.transport_node.host_fqdn": {k: v["host_fqdn"] for k, v in tns.items()},
            "nextgen_vmware_nsx.transport_node.compute_collection_id": {k: v["compute_collection_id"] for k, v in tns.items()},
            "nextgen_vmware_nsx.edge.node.datapath.cpu_max_core_pct": {e["edge_id"]: e["cpu_max_core_pct"] for e in edges},
            "nextgen_vmware_nsx.edge.node.datapath.cpu_avg_core_pct": {e["edge_id"]: e["cpu_avg_core_pct"] for e in edges},
            "nextgen_vmware_nsx.edge.node.service_cpu_pct": {e["edge_id"]: e["service_cpu_pct"] for e in edges},
            "nextgen_vmware_nsx.edge.node.mem_used_pct": {e["edge_id"]: e["mem_used_pct"] for e in edges},
            "nextgen_vmware_nsx.edge.node.ha_state": {e["edge_id"]: e["ha_state"] for e in edges},
            "nextgen_vmware_nsx.routing.bgp.neighbor.established": {k: v["established"] for k, v in bgp.items()},
            "nextgen_vmware_nsx.routing.bgp.neighbor.state": {k: v["state"] for k, v in bgp.items()},
        }

    @staticmethod
    def _build_esxi_pmapi_map(host_rec: Mapping[str, Any], snap: Mapping[str, Any]) -> Dict[str, Any]:
        fqdn = host_rec["esxi_host"]
        h_vms = [v for v in snap["vms"] if v["esxi_host"] == fqdn]
        h_luns = [l for l in snap["luns"] if l["esxi_host"] == fqdn]
        h_nics = list(host_rec.get("nics") or [])
        ds_id = host_rec["datastore_id"]
        ds_rec = next((d for d in snap["datastores"] if d["datastore_id"] == ds_id), None)

        mem_cap = 512 * 1024**3
        mem_consumed = int(mem_cap * float(host_rec["mem_usage_pct"]) / 100.0)
        mem_balloon = int(mem_cap * float(host_rec["mem_balloon_pct"]) / 100.0)
        mem_swapped = int(mem_cap * 0.02) if float(host_rec["mem_swapin_rate_bps"]) > 0 else 0

        return {
            "nextgen_vmware_esxi.esxi.responding": host_rec["esxi_responding"],
            "nextgen_vmware_esxi.refresh.age": host_rec["snapshot_age_sec"],
            "nextgen_vmware_esxi.refresh.latency": 0.31,
            "nextgen_vmware_esxi.poll.consecutive_failures": host_rec["poll_consecutive_failures"],
            "nextgen_vmware_esxi.host.cpu.utilization_pct": host_rec["cpu_usage_pct"],
            "nextgen_vmware_esxi.host.cpu.ready_pct": host_rec["cpu_ready_pct"],
            "nextgen_vmware_esxi.host.memory.capacity_bytes": mem_cap,
            "nextgen_vmware_esxi.host.memory.consumed_bytes": mem_consumed,
            "nextgen_vmware_esxi.host.memory.ballooned_bytes": mem_balloon,
            "nextgen_vmware_esxi.host.memory.swapped_bytes": mem_swapped,
            "nextgen_vmware_esxi.host.memory.state": host_rec["host_memory_state"],
            "nextgen_vmware_esxi.host.ha.fdm_state": host_rec["ha_fdm_state"],
            "nextgen_vmware_esxi.host.vms.indom_truncated": 0,
            "nextgen_vmware_esxi.host.pcpu.utilization_pct": {
                f"pcpu{i}": val for i, val in enumerate(host_rec.get("pcpu_utilization") or [])
            },
            "nextgen_vmware_esxi.host.numa.local_mem_percent": {
                f"numa{i}": val for i, val in enumerate(host_rec.get("numa_local_mem_pct") or [])
            },
            "nextgen_vmware_esxi.vm.power_state": {v["vm_name"]: 1 for v in h_vms},
            "nextgen_vmware_esxi.vm.vcpus": {v["vm_name"]: v["vcpus"] for v in h_vms},
            "nextgen_vmware_esxi.vm.cpu.ready_pct": {v["vm_name"]: v["cpu_ready_pct"] for v in h_vms},
            "nextgen_vmware_esxi.vm.cpu.costop_pct": {v["vm_name"]: v["cpu_costop_pct"] for v in h_vms},
            "nextgen_vmware_esxi.vm.cpu.maxlimited_pct": {v["vm_name"]: v["cpu_maxlimited_pct"] for v in h_vms},
            "nextgen_vmware_esxi.vm.memory.ballooned_bytes": {
                v["vm_name"]: int(mem_balloon / max(1, len(h_vms))) for v in h_vms
            },
            "nextgen_vmware_esxi.vm.memory.swapin_rate_bps": {v["vm_name"]: v["mem_swapin_rate_bps"] for v in h_vms},
            "nextgen_vmware_esxi.vm.storage.read_iops": {v["vm_name"]: v["storage_read_iops"] for v in h_vms},
            "nextgen_vmware_esxi.vm.storage.write_iops": {v["vm_name"]: v["storage_write_iops"] for v in h_vms},
            "nextgen_vmware_esxi.vm.net.rx_dropped": {v["vm_name"]: v["net_rx_dropped"] for v in h_vms},
            "nextgen_vmware_esxi.vm.net.tx_dropped": {v["vm_name"]: v["net_tx_dropped"] for v in h_vms},
            "nextgen_vmware_esxi.vm.snapshot.count": {v["vm_name"]: v["snapshot_count"] for v in h_vms},
            "nextgen_vmware_esxi.vm.snapshot.oldest_age_seconds": {v["vm_name"]: v["snapshot_oldest_age_seconds"] for v in h_vms},
            "nextgen_vmware_esxi.vm.datastore": {v["vm_name"]: v["datastore"] for v in h_vms},
            "nextgen_vmware_esxi.storage.lun.davg_read_ms": {l["lun_id"]: l["davg_read_ms"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.davg_write_ms": {l["lun_id"]: l["davg_write_ms"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.kavg_read_ms": {l["lun_id"]: l["kavg_read_ms"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.kavg_write_ms": {l["lun_id"]: l["kavg_write_ms"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.qavg_read_ms": {l["lun_id"]: l["qavg_read_ms"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.qavg_write_ms": {l["lun_id"]: l["qavg_write_ms"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.gavg_read_ms": {l["lun_id"]: l["gavg_read_ms"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.gavg_write_ms": {l["lun_id"]: l["gavg_write_ms"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.read_iops": {l["lun_id"]: l["read_iops"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.write_iops": {l["lun_id"]: l["write_iops"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.queue_depth": {l["lun_id"]: l["queue_depth"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.commands_aborted": {l["lun_id"]: 3 if l["paths_dead"] > 0 else 0 for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.bus_resets": {l["lun_id"]: 1 if l["paths_dead"] > 0 else 0 for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.paths_active": {l["lun_id"]: l["paths_active"] for l in h_luns},
            "nextgen_vmware_esxi.storage.lun.paths_dead": {l["lun_id"]: l["paths_dead"] for l in h_luns},
            "nextgen_vmware_esxi.storage.datastore.availability_state": {
                ds_id: 2 if (ds_rec and ds_rec["accessible"] == 0) else 0
            },
            "nextgen_vmware_esxi.storage.datastore.capacity_bytes": {
                ds_id: ds_rec["capacity_bytes"] if ds_rec else 64 * 1024**4
            },
            "nextgen_vmware_esxi.storage.datastore.free_bytes": {
                ds_id: ds_rec["free_bytes"] if ds_rec else 22 * 1024**4
            },
            "nextgen_vmware_esxi.net.nic.rx_bytes_per_sec": {n["nic"]: 420_000_000.0 if n["link_up"] else 0.0 for n in h_nics},
            "nextgen_vmware_esxi.net.nic.tx_bytes_per_sec": {n["nic"]: 390_000_000.0 if n["link_up"] else 0.0 for n in h_nics},
            "nextgen_vmware_esxi.net.nic.dropped_rx": {n["nic"]: n["dropped_rx"] for n in h_nics},
            "nextgen_vmware_esxi.net.nic.dropped_tx": {n["nic"]: n["dropped_tx"] for n in h_nics},
            "nextgen_vmware_esxi.net.nic.link_up": {n["nic"]: n["link_up"] for n in h_nics},
            "nextgen_vmware_esxi.net.nic.link_speed_mbps": {n["nic"]: n["link_speed_mbps"] for n in h_nics},
            "nextgen_vmware_esxi.posture.ssh_enabled": 1 if host_rec["ssh_enabled"] else 0,
            "nextgen_vmware_esxi.posture.lockdown_mode": 1 if host_rec["lockdown_mode"] else 0,
        }
