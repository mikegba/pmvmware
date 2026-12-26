"""Declarative 20-second cascading-failure replay fixtures anchored to 428/429/430 PMNS contracts."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Tuple

VALID_SCENARIOS: Tuple[str, ...] = (
    "nominal",
    "apd_cascade",
    "noisy_neighbor_cpu",
    "vsan_congestion",
    "nsx_dpdk_pin",
    "lockdown_and_shed",
)


class MockVmwareSource:
    """Deterministic 20-second tick replay fixture generator for offline validation."""

    def __init__(
        self,
        scenario: str = "nominal",
        *,
        seed: int = 42,
        tick_seconds: int = 20,
        base_ts: int = 1798200000,
    ) -> None:
        if scenario not in VALID_SCENARIOS:
            raise ValueError(f"Unknown scenario {scenario!r}; expected one of {VALID_SCENARIOS}")
        self.scenario = scenario
        self.seed = int(seed)
        self.tick_seconds = max(1, int(tick_seconds))
        self.base_ts = (int(base_ts) // 20) * 20
        self._tick = 0

    def next_tick(self) -> Dict[str, Any]:
        """Advance by one 20-second watermark tick and return a unified 428/429/430 snapshot."""
        t = self._tick
        self._tick += 1
        bucket_ts = self.base_ts + t * 20

        clusters_meta = (
            ("cl-m2-core-01", "vc-prod-01", "M2", "edge-m2-01", "ds-pure-nvme-01"),
            ("cl-edc-core-01", "vc-prod-01", "EDC", "edge-edc-01", "ds-vsan-edc-01"),
            ("cl-gcve-dr-01", "vc-prod-02", "GCVE", "edge-gcve-01", "ds-vsan-gcve-01"),
        )

        hosts: List[Dict[str, Any]] = []
        nsx_nodes: Dict[str, Dict[str, Any]] = {}
        vms: List[Dict[str, Any]] = []
        luns: List[Dict[str, Any]] = []
        datastores: List[Dict[str, Any]] = []

        # Default vCenter & NSX control-plane state
        vcenter_poll_latency = 0.85
        host_perf_shed = False
        cert_expiry_days = 145
        active_alarms_red = 0
        nsx_cp_status = "UP"
        bfd_up = 48
        bfd_down = 0
        bgp_peers_down = 0

        # Scenario phase gates (deterministic progression: nominal -> fault -> recovery)
        apd_active = self.scenario == "apd_cascade" and (3 <= t <= 8)
        noisy_active = self.scenario == "noisy_neighbor_cpu" and (2 <= t <= 9)
        vsan_active = self.scenario == "vsan_congestion" and (2 <= t <= 9)
        dpdk_active = self.scenario == "nsx_dpdk_pin" and (2 <= t <= 9)
        # lockdown_and_shed: 4 hosts always in Lockdown Mode; tick 3 trips 2.8s poll -> fixed 300s (15 ticks) shed
        shed_active = self.scenario == "lockdown_and_shed" and (3 <= t < 18)
        if self.scenario == "lockdown_and_shed" and t == 3:
            vcenter_poll_latency = 2.82
        elif shed_active:
            vcenter_poll_latency = 0.92
            host_perf_shed = True

        if self.scenario == "apd_cascade" and apd_active:
            active_alarms_red = 3

        # Build 24 hosts (8 per cluster)
        for c_idx, (cid, vcid, site, edge_id, ds_id) in enumerate(clusters_meta):
            for h_num in range(1, 9):
                fqdn = f"esxi-{site.lower()}-{h_num:02d}.prod.local"
                sku = "PowerEdge R760" if h_num <= 4 else "ProLiant DL380 Gen11"
                build = "23794027" if h_num <= 6 else "23305546"
                lockdown = True
                esxi_direct = True
                ssh_enabled = False
                conn_state = "connected"
                maint = False

                if self.scenario == "lockdown_and_shed" and cid == "cl-edc-core-01" and h_num <= 4:
                    lockdown = True
                    esxi_direct = False
                elif self.scenario == "nominal" and cid == "cl-m2-core-01" and h_num == 8:
                    # Keep 1 host in planned maintenance to verify denominator exclusion
                    maint = True

                wave = math.sin((t + h_num + c_idx) * 0.45) * 0.6
                cpu_usage = round(38.0 + (h_num * 2.1) + wave * 3.0, 2)
                cpu_ready: Any = round(1.8 + abs(wave), 2)
                cpu_costop: Any = round(0.35 + abs(wave) * 0.15, 2)
                cpu_maxlim = 0.0
                mem_usage = round(54.0 + (h_num * 1.4), 2)
                mem_balloon_pct = 0.4
                mem_swapin_bps = 0.0
                mem_state = 0  # High
                lun_gavg = round(3.2 + abs(wave), 2)
                lun_iops = 240.0
                paths_active = 4
                paths_dead = 0
                ds_accessible = 1
                vsan_cong = 4
                vsan_lat = 2.4
                ha_fdm = 1

                if noisy_active and fqdn == "esxi-m2-04.prod.local":
                    cpu_ready = 18.5
                    cpu_costop = 6.2
                    cpu_maxlim = 2.0
                    cpu_usage = 78.4

                if apd_active and cid == "cl-m2-core-01" and h_num <= 2:
                    paths_active = 0
                    paths_dead = 2
                    lun_iops = 0.0  # APD collapses IOPS to 0 — tests APD 100% PSI bypass
                    lun_gavg = 84.0
                    ds_accessible = 0

                if vsan_active and cid == "cl-edc-core-01" and sku == "PowerEdge R760" and h_num <= 3:
                    vsan_cong = 90
                    vsan_lat = 42.5
                    lun_gavg = 42.5

                if dpdk_active and cid == "cl-m2-core-01" and h_num <= 4:
                    # Correlated transport-node BFD impact on edge-m2-01 cohort
                    bfd_down = 4
                    bfd_up = 44
                    bgp_peers_down = 1

                if shed_active and not esxi_direct:
                    # 429 shed drops host QueryPerf (10:92/10:93) to None for Lockdown hosts
                    cpu_ready = None
                    cpu_costop = None

                host_entry = {
                    "entity_id": f"{vcid}::{fqdn}",
                    "esxi_host": fqdn,
                    "cluster_id": cid,
                    "vcenter_id": vcid,
                    "datastore_id": ds_id,
                    "nsx_tn_id": f"tn-{fqdn.split('.', 1)[0]}",
                    "nsx_edge": edge_id,
                    "uplink": "vmnic0" if h_num % 2 == 1 else "vmnic1",
                    "hardware_sku": sku,
                    "esxi_build": build,
                    "site": site,
                    "connection_state": conn_state,
                    "maintenance_mode": maint,
                    "esxi_responding": 1,
                    "esxi_direct_available": esxi_direct,
                    "lockdown_mode": lockdown,
                    "ssh_enabled": ssh_enabled,
                    "ha_fdm_state": ha_fdm,
                    "snapshot_age_sec": 12.0,
                    "poll_consecutive_failures": 0,
                    "host_perf_shed": host_perf_shed,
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
                    "datastore_free_pct": 34.0,
                    "vsan_congestion_max": vsan_cong,
                    "vsan_client_latency_ms": vsan_lat,
                    "bfd_tunnels_up": bfd_up,
                    "bfd_tunnels_down": bfd_down if (dpdk_active and cid == "cl-m2-core-01" and h_num <= 4) else 0,
                    "edge_dpdk_max_core_pct": 99.0 if (dpdk_active and edge_id == "edge-m2-01") else 22.0,
                    "bgp_peers_down": bgp_peers_down if (dpdk_active and edge_id == "edge-m2-01") else 0,
                    "pcpu_utilization": [round(cpu_usage + (i % 4) * 3.5, 1) for i in range(8)],
                    "numa_local_mem_pct": [97.4, 96.8],
                    "nics": [
                        {"nic": "vmnic0", "link_up": 1, "link_speed_mbps": 25000, "dropped_rx": 0.0, "dropped_tx": 0.0},
                        {"nic": "vmnic1", "link_up": 1, "link_speed_mbps": 25000, "dropped_rx": 0.0, "dropped_tx": 0.0},
                    ],
                }
                hosts.append(host_entry)

                # NSX 430 transport node entry with additive 10:59 & 10:60 fields
                tn_id = f"tn-{fqdn.split('.', 1)[0]}"
                nsx_nodes[tn_id] = {
                    "host_fqdn": fqdn,
                    "compute_collection_id": f"{vcid}:{cid}",
                    "status_label": "DEGRADED" if (dpdk_active and cid == "cl-m2-core-01" and h_num <= 4) else "UP",
                    "pnic_up_count": 2,
                    "bfd_sessions_up": 2 if not (dpdk_active and cid == "cl-m2-core-01" and h_num <= 4) else 1,
                    "bfd_sessions_down": 1 if (dpdk_active and cid == "cl-m2-core-01" and h_num <= 4) else 0,
                }

            # Shared datastore per cluster
            datastores.append(
                {
                    "datastore_id": ds_id,
                    "cluster_id": cid,
                    "type": "VMFS" if cid == "cl-m2-core-01" else "vsan",
                    "accessible": 0 if (apd_active and ds_id == "ds-pure-nvme-01") else 1,
                    "capacity_bytes": 64 * 1024**4,
                    "free_bytes": 22 * 1024**4,
                    "free_pct": 34.4,
                }
            )

        # Representative LUNs (including one idle probe LUN < 10 IOPS with high probe latency)
        luns.extend(
            [
                {
                    "lun_id": "naa.60002ac00000000000000042",
                    "esxi_host": "esxi-m2-04.prod.local",
                    "cluster_id": "cl-m2-core-01",
                    "davg_read_ms": 81.0 if apd_active else 2.8,
                    "davg_write_ms": 84.0 if apd_active else 3.1,
                    "kavg_read_ms": 3.0 if apd_active else 0.3,
                    "kavg_write_ms": 3.2 if apd_active else 0.4,
                    "gavg_read_ms": 84.0 if apd_active else 3.1,
                    "gavg_write_ms": 87.2 if apd_active else 3.5,
                    "read_iops": 0.0 if apd_active else 190.0,
                    "write_iops": 0.0 if apd_active else 110.0,
                    "queue_depth": 0.0 if apd_active else 8.0,
                    "paths_active": 0 if apd_active else 4,
                    "paths_dead": 2 if apd_active else 0,
                },
                {
                    # Idle probe LUN (< 10 IOPS) with elevated single-probe latency -> must NOT breach SLI
                    "lun_id": "naa.60002ac00000000000000099-idle",
                    "esxi_host": "esxi-m2-04.prod.local",
                    "cluster_id": "cl-m2-core-01",
                    "davg_read_ms": 38.0,
                    "davg_write_ms": 0.0,
                    "kavg_read_ms": 0.2,
                    "kavg_write_ms": 0.0,
                    "gavg_read_ms": 38.2,
                    "gavg_write_ms": 0.0,
                    "read_iops": 2.0,
                    "write_iops": 1.0,
                    "queue_depth": 1.0,
                    "paths_active": 4,
                    "paths_dead": 0,
                },
            ]
        )

        # Representative VMs on esxi-m2-04.prod.local (428 per-VM attribution)
        vms.extend(
            [
                {
                    "vm_id": "vm-107",
                    "vm_name": "vm-batch-07",
                    "esxi_host": "esxi-m2-04.prod.local",
                    "cluster_id": "cl-m2-core-01",
                    "vcpus": 16,
                    "cpu_ready_pct": 18.5 if noisy_active else 1.4,
                    "cpu_costop_pct": 6.2 if noisy_active else 0.2,
                    "cpu_maxlimited_pct": 1.8 if noisy_active else 0.0,
                    "mem_swapin_rate_bps": 0.0,
                    "storage_read_iops": 620.0 if noisy_active else 85.0,
                    "storage_write_iops": 2400.0 if noisy_active else 60.0,
                    "net_rx_dropped": 0.0,
                    "net_tx_dropped": 0.0,
                    "snapshot_count": 2 if noisy_active else 0,
                    "snapshot_oldest_age_seconds": 302400 if noisy_active else 0,
                    "datastore": "ds-pure-nvme-01",
                },
                {
                    "vm_id": "vm-108",
                    "vm_name": "vm-payments-api-01",
                    "esxi_host": "esxi-m2-04.prod.local",
                    "cluster_id": "cl-m2-core-01",
                    "vcpus": 4,
                    "cpu_ready_pct": 11.2 if noisy_active else 0.9,
                    "cpu_costop_pct": 0.4,
                    "cpu_maxlimited_pct": 0.0,
                    "mem_swapin_rate_bps": 0.0,
                    "storage_read_iops": 110.0,
                    "storage_write_iops": 95.0,
                    "net_rx_dropped": 0.0,
                    "net_tx_dropped": 0.0,
                    "snapshot_count": 0,
                    "snapshot_oldest_age_seconds": 0,
                    "datastore": "ds-pure-nvme-01",
                },
            ]
        )

        # NSX Edges
        nsx_edges = [
            {
                "edge_id": "edge-m2-01",
                "cluster_id": "cl-m2-core-01",
                "cpu_max_core_pct": 99.0 if dpdk_active else 24.0,
                "cpu_avg_core_pct": 24.0 if dpdk_active else 16.0,
                "service_cpu_pct": 18.0,
                "mem_used_pct": 46.0,
                "ha_state": "ACTIVE",
            },
            {
                "edge_id": "edge-edc-01",
                "cluster_id": "cl-edc-core-01",
                "cpu_max_core_pct": 21.0,
                "cpu_avg_core_pct": 14.0,
                "service_cpu_pct": 12.0,
                "mem_used_pct": 41.0,
                "ha_state": "ACTIVE",
            },
            {
                "edge_id": "edge-gcve-01",
                "cluster_id": "cl-gcve-dr-01",
                "cpu_max_core_pct": 18.0,
                "cpu_avg_core_pct": 12.0,
                "service_cpu_pct": 10.0,
                "mem_used_pct": 38.0,
                "ha_state": "ACTIVE",
            },
        ]

        clusters = [
            {
                "cluster_id": "cl-m2-core-01",
                "vcenter_id": "vc-prod-01",
                "ha_enabled": True,
                "ha_failover_deficit": 1 if apd_active else 0,
                "ha_isolated_hosts": 1 if apd_active else 0,
                "ha_heartbeat_datastores": 2,
                "drs_enabled": True,
                "drs_score_pct": 88.0 if not apd_active else 62.0,
                "drs_active_vmotions": 4 if noisy_active else 0,
                "vsan_enabled": False,
                "vsan_health_status": "green",
                "vsan_resync_objects": 0,
                "vsan_resync_eta_sec": 0,
                "vsan_congestion_max": 0,
            },
            {
                "cluster_id": "cl-edc-core-01",
                "vcenter_id": "vc-prod-01",
                "ha_enabled": True,
                "ha_failover_deficit": 0,
                "ha_isolated_hosts": 0,
                "ha_heartbeat_datastores": 2,
                "drs_enabled": True,
                "drs_score_pct": 91.0 if not vsan_active else 74.0,
                "drs_active_vmotions": 1,
                "vsan_enabled": True,
                "vsan_health_status": "red" if vsan_active else "green",
                "vsan_resync_objects": 42 if vsan_active else 0,
                "vsan_resync_eta_sec": 1800 if vsan_active else 0,
                "vsan_congestion_max": 90 if vsan_active else 4,
            },
            {
                "cluster_id": "cl-gcve-dr-01",
                "vcenter_id": "vc-prod-02",
                "ha_enabled": True,
                "ha_failover_deficit": 0,
                "ha_isolated_hosts": 0,
                "ha_heartbeat_datastores": 2,
                "drs_enabled": True,
                "drs_score_pct": 95.0,
                "drs_active_vmotions": 0,
                "vsan_enabled": True,
                "vsan_health_status": "green",
                "vsan_resync_objects": 0,
                "vsan_resync_eta_sec": 0,
                "vsan_congestion_max": 2,
            },
        ]

        return {
            "bucket_ts": bucket_ts,
            "tick": t,
            "scenario": self.scenario,
            "vcenter_responding": 1,
            "vcenter_poll_latency_sec": vcenter_poll_latency,
            "vcenter_snapshot_age_sec": 12.0,
            "host_perf_shed": host_perf_shed,
            "cert_expiry_days": cert_expiry_days,
            "active_alarms_red": active_alarms_red,
            "nsx": {
                "control_plane_status": nsx_cp_status,
                "bfd_tunnels_up": bfd_up,
                "bfd_tunnels_down": bfd_down,
                "bgp_peers_down": bgp_peers_down,
                "edges": nsx_edges,
                "transport_nodes": nsx_nodes,
            },
            "clusters": clusters,
            "hosts": hosts,
            "datastores": datastores,
            "luns": luns,
            "vms": vms,
        }
