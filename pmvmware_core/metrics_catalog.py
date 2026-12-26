"""PCP -T metric inspector catalog and low-cardinality Plane A OpenMetrics exposition."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping

VMWARE_METRIC_CATALOG: Dict[str, Dict[str, Any]] = {
    "nextgen_vmware_esxi.host.cpu.ready_pct": {
        "pmid": "428.10.4",
        "type": "PM_TYPE_FLOAT",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "cpu",
        "lens": "lens1_impact",
        "units": "% (0..50% fixed y-axis)",
        "bad_direction": "higher",
        "degraded_threshold": 5.0,
        "impaired_threshold": 10.0,
        "aggregation": "max",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-cpu-ready.md",
        "modelled": True,
        "formula": "min(100, max(ready_pct, costop_pct*3, maxlimited_pct*2)) [MODELLED]",
        "helptext": "Host CPU scheduler wait synthesized from 20s vSphere cpu.ready.summation counter (ADR-P006 FM-26).",
    },
    "nextgen_vmware_vcenter.host.cpu.ready_pct": {
        "pmid": "429.10.92",
        "type": "PM_TYPE_FLOAT",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "cpu",
        "lens": "lens1_impact",
        "units": "% (0..50% fixed y-axis)",
        "bad_direction": "higher",
        "degraded_threshold": 5.0,
        "impaired_threshold": 10.0,
        "aggregation": "max",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-cpu-ready.md",
        "modelled": True,
        "formula": "Host-only QueryPerf cpu.ready.summation (capped <=128 hosts; PM_ERR_VALUE during 300s shed)",
        "helptext": "Per-host CPU Ready collected via vCenter host-only QueryPerf when direct ESXi polling is unavailable.",
    },
    "nextgen_vmware_esxi.vm.cpu.costop_pct": {
        "pmid": "428.10.29",
        "type": "PM_TYPE_FLOAT",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "cpu",
        "lens": "lens1_impact",
        "units": "% (0..50% fixed y-axis)",
        "bad_direction": "higher",
        "degraded_threshold": 1.5,
        "impaired_threshold": 3.0,
        "aggregation": "max",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-cpu-costop.md",
        "modelled": True,
        "formula": "costop_pct >= 3.0% breaches CPU scheduler SLI",
        "helptext": "Percentage of 20s interval a multi-vCPU VM waited for synchronized pCPU co-scheduling.",
    },
    "nextgen_vmware_esxi.host.memory.state": {
        "pmid": "428.10.14",
        "type": "PM_TYPE_U32",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "memory",
        "lens": "lens1_impact",
        "units": "enum (0=High,1=Soft,2=Hard,3=Low)",
        "bad_direction": "higher",
        "degraded_threshold": 1,
        "impaired_threshold": 2,
        "aggregation": "max",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-memory-reclaim.md",
        "modelled": True,
        "formula": "Memory Proxy PSI maps Soft(1)=35%, Hard(2)=75%, Low(3)=100% alongside balloon and swapin_rate",
        "helptext": "ESXi VMkernel memory reclamation pressure state (0=high, 1=soft, 2=hard, 3=low).",
    },
    "nextgen_vmware_esxi.storage.lun.gavg_read_ms": {
        "pmid": "428.10.44",
        "type": "PM_TYPE_FLOAT",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "storage",
        "lens": "lens1_impact",
        "units": "ms mean (0..50ms fixed y-axis)",
        "bad_direction": "higher",
        "degraded_threshold": 15.0,
        "impaired_threshold": 25.0,
        "aggregation": "max",
        "is_mean": True,
        "runbook": "docs/runbooks/vmware-storage-latency.md",
        "modelled": True,
        "formula": "Per-interval mean (DAVG+KAVG); 100% on APD (paths_active==0 & paths_dead>0); else gated by >=10 IOPS",
        "helptext": "Guest-perceived LUN read latency per-interval mean (DAVG + KAVG); gated by >=10 IOPS floor unless All-Paths-Down.",
    },
    "nextgen_vmware_vcenter.vsan.host.congestion.ssd": {
        "pmid": "429.10.66",
        "type": "PM_TYPE_U32",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "storage",
        "lens": "lens1_impact",
        "units": "0..255 congestion score",
        "bad_direction": "higher",
        "degraded_threshold": 25,
        "impaired_threshold": 50,
        "aggregation": "max",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-vsan-congestion.md",
        "modelled": False,
        "formula": "Congestion >= 50 breaches vSAN storage SLI",
        "helptext": "vSAN SSD tier backpressure congestion score reported per host.",
    },
    "nextgen_vmware_vcenter.cluster.ha.failover_deficit": {
        "pmid": "429.10.28",
        "type": "PM_TYPE_U32",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "cluster_ha",
        "lens": "lens4_config",
        "units": "hosts",
        "bad_direction": "higher",
        "degraded_threshold": 1,
        "impaired_threshold": 1,
        "aggregation": "max",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-ha-deficit.md",
        "modelled": False,
        "formula": "failover_deficit > 0 breaches Cluster HA SLI and Lens 4 posture",
        "helptext": "Gap between target and current vSphere HA failover capacity.",
    },
    "nextgen_vmware_nsx.edge.node.datapath.cpu_max_core_pct": {
        "pmid": "430.10.24",
        "type": "PM_TYPE_FLOAT",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "network",
        "lens": "lens1_impact",
        "units": "% (0..100% fixed y-axis)",
        "bad_direction": "higher",
        "degraded_threshold": 70.0,
        "impaired_threshold": 85.0,
        "aggregation": "max",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-nsx-dpdk.md",
        "modelled": False,
        "formula": "cpu_max_core_pct >= 85.0% breaches NSX datapath SLI even when avg core is low",
        "helptext": "Hottest single DPDK fastpath core on an NSX Edge Transport Node.",
    },
    "nextgen_vmware_nsx.transport_node.host_fqdn": {
        "pmid": "430.10.59",
        "type": "PM_TYPE_STRING",
        "sem": "PM_SEM_DISCRETE",
        "subsystem": "network",
        "lens": "lens6_observability",
        "units": "identifier",
        "bad_direction": "none",
        "degraded_threshold": None,
        "impaired_threshold": None,
        "aggregation": "latest",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-nsx-join.md",
        "modelled": False,
        "formula": "300s cold-cache cross-layer join key to vCenter 429 host indom",
        "helptext": "Host FQDN exported by pmda_vmware_nsx for deterministic cross-layer stitching.",
    },
    "nextgen_vmware_vcenter.poll.host_perf_shed": {
        "pmid": "429.10.101",
        "type": "PM_TYPE_U32",
        "sem": "PM_SEM_INSTANT",
        "subsystem": "observability",
        "lens": "lens6_observability",
        "units": "flag (1=shed,0=active)",
        "bad_direction": "higher",
        "degraded_threshold": 1,
        "impaired_threshold": 1,
        "aggregation": "max",
        "is_mean": False,
        "runbook": "docs/runbooks/vmware-vcenter-shed.md",
        "modelled": False,
        "formula": "Trips > 2.5s poll latency; remains 1 for fixed 300s cooldown",
        "helptext": "vCenter PMDA synchronous circuit-breaker flag indicating host QueryPerf shedding.",
    },
}


def _esc_label(val: Any) -> str:
    s = str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", "")
    return s


def format_openmetrics_plane_a(snapshot: Mapping[str, Any], *, scope: str) -> str:
    """Emit low-cardinality Plane A OpenMetrics exposition (zero VM names or LUN WWIDs)."""
    lines: List[str] = [
        "# HELP pmvmware_slo_good_minutes_total Good minutes in active window.",
        "# TYPE pmvmware_slo_good_minutes_total gauge",
        "# HELP pmvmware_slo_bad_minutes_total Bad minutes in active window.",
        "# TYPE pmvmware_slo_bad_minutes_total gauge",
        "# HELP pmvmware_slo_unknown_minutes_total Unknown minutes in active window (never zero-filled).",
        "# TYPE pmvmware_slo_unknown_minutes_total gauge",
        "# HELP pmvmware_proxy_psi_pct Synthesized vSphere Proxy PSI percentage (explicitly labelled MODELLED).",
        "# TYPE pmvmware_proxy_psi_pct gauge",
        "# HELP pmvmware_dark_hosts Host count per mutually exclusive Dark-Host bucket.",
        "# TYPE pmvmware_dark_hosts gauge",
        "# HELP pmvmware_ha_failover_deficit Active vSphere HA failover deficit per cluster.",
        "# TYPE pmvmware_ha_failover_deficit gauge",
        "# HELP pmvmware_nsx_edge_dpdk_max_core_pct Hottest DPDK fastpath core per NSX Edge.",
        "# TYPE pmvmware_nsx_edge_dpdk_max_core_pct gauge",
        "# HELP pmvmware_watchdog_poll_latency_seconds Latest PMDA poll latency in seconds.",
        "# TYPE pmvmware_watchdog_poll_latency_seconds gauge",
        "# HELP pmvmware_watchdog_host_perf_shed Whether vCenter 429 host QueryPerf circuit breaker is active.",
        "# TYPE pmvmware_watchdog_host_perf_shed gauge",
    ]

    sc = _esc_label(scope)
    slo = snapshot.get("slo") or snapshot.get("fleet_slo") or {}
    cluster_lbl = _esc_label(snapshot.get("cluster_id") or "all")
    lines.append(f'pmvmware_slo_good_minutes_total{{scope="{sc}",cluster_id="{cluster_lbl}"}} {int(slo.get("good_minutes") or 0)}')
    lines.append(f'pmvmware_slo_bad_minutes_total{{scope="{sc}",cluster_id="{cluster_lbl}"}} {int(slo.get("bad_minutes") or 0)}')
    lines.append(f'pmvmware_slo_unknown_minutes_total{{scope="{sc}",cluster_id="{cluster_lbl}"}} {int(slo.get("unknown_minutes") or 0)}')

    psi = snapshot.get("proxy_psi")
    if isinstance(psi, dict):
        for res in ("cpu", "mem", "storage", "net"):
            entry = psi.get(res)
            val = entry.get("value") if isinstance(entry, dict) else entry
            if val is not None:
                lines.append(
                    f'pmvmware_proxy_psi_pct{{scope="{sc}",cluster_id="{cluster_lbl}",resource="{res}",source="MODELLED"}} {float(val):.2f}'
                )

    dark = snapshot.get("dark_hosts")
    if isinstance(dark, dict):
        for bucket, count in dark.items():
            lines.append(
                f'pmvmware_dark_hosts{{scope="{sc}",cluster_id="{cluster_lbl}",bucket="{_esc_label(bucket)}"}} {int(count)}'
            )

    ha = snapshot.get("ha")
    if isinstance(ha, dict):
        lines.append(
            f'pmvmware_ha_failover_deficit{{cluster_id="{cluster_lbl}"}} {int(ha.get("failover_deficit") or 0)}'
        )
    for cl in snapshot.get("clusters") or ():
        if isinstance(cl, dict):
            cid = _esc_label(cl.get("cluster_id") or "unknown")
            lines.append(f'pmvmware_ha_failover_deficit{{cluster_id="{cid}"}} {int(cl.get("ha_failover_deficit") or 0)}')

    nsx = snapshot.get("nsx")
    if isinstance(nsx, dict):
        for edge in nsx.get("edges") or ():
            if isinstance(edge, dict):
                eid = _esc_label(edge.get("edge_id") or "unknown")
                lines.append(
                    f'pmvmware_nsx_edge_dpdk_max_core_pct{{nsx_edge="{eid}"}} {float(edge.get("cpu_max_core_pct") or 0.0):.2f}'
                )

    wd = snapshot.get("watchdog") or {}
    lines.append(
        f'pmvmware_watchdog_poll_latency_seconds{{scope="{sc}"}} {float(wd.get("poll_latency_sec") or 0.0):.3f}'
    )
    lines.append(
        f'pmvmware_watchdog_host_perf_shed{{scope="{sc}"}} {1 if wd.get("host_perf_shed") else 0}'
    )
    lines.append("# EOF")
    return "\n".join(lines) + "\n"
