"""20-second native Good-Minute SLO and explicit MODELLED Proxy PSI engine for pmvmware."""

from __future__ import annotations

import math
from collections import deque
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

from .models import IntervalVerdict, MinuteRollup

TICK_INTERVAL_SEC = 20
STALE_THRESHOLD_SEC = 60.0
LUN_IOPS_FLOOR = 10.0
WINDOW_TICK_MAP: Dict[str, int] = {
    "5m": 15,
    "15m": 45,
    "30m": 90,
    "1h": 180,
    "3h": 540,
    "6h": 1080,
    "24h": 4320,
}

# Aligned with pmda_vmware_esxi (domain 428) ESXi kernel memory state enum:
# 0=high, 1=soft, 2=hard, 3=low
_MEM_STATE_WEIGHT: Dict[int, float] = {
    0: 0.0,    # High (healthy)
    1: 35.0,   # Soft (ballooning active)
    2: 75.0,   # Hard (compression/swapping active — breaches SLI)
    3: 100.0,  # Low (severe memory starvation — breaches SLI)
}


def align_bucket_ts(ts: float) -> int:
    """Align any UTC timestamp to its 20-second vSphere PerfManager watermark bucket."""
    return int(math.floor(float(ts) / TICK_INTERVAL_SEC) * TICK_INTERVAL_SEC)


def _opt_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(val)
        return None if (math.isnan(f) or math.isinf(f)) else f
    except (TypeError, ValueError):
        return None


def compute_proxy_psi(sample: Mapping[str, Any]) -> Tuple[Dict[str, Optional[float]], Dict[str, str]]:
    """Synthesize bounded 0..100% MODELLED Proxy PSI values for CPU, Memory, Storage, and Net/NSX."""
    psi: Dict[str, Optional[float]] = {"cpu": None, "mem": None, "storage": None, "net": None}
    sources: Dict[str, str] = {
        "cpu": "MODELLED",
        "mem": "MODELLED",
        "storage": "MODELLED",
        "net": "MODELLED",
    }

    # --- CPU Proxy PSI ---
    host_perf_shed = bool(sample.get("host_perf_shed"))
    esxi_direct = sample.get("esxi_direct_available", True)
    ready = _opt_float(sample.get("cpu_ready_pct"))
    costop = _opt_float(sample.get("cpu_costop_pct"))
    maxlim = _opt_float(sample.get("cpu_maxlimited_pct"))
    if host_perf_shed and not esxi_direct and ready is None and costop is None:
        psi["cpu"] = None
    elif any(v is not None for v in (ready, costop, maxlim)):
        r = max(0.0, ready or 0.0)
        c = max(0.0, costop or 0.0) * 3.0
        m = max(0.0, maxlim or 0.0) * 2.0
        psi["cpu"] = round(min(100.0, max(r, c, m)), 2)

    # --- Memory Proxy PSI ---
    balloon_pct = _opt_float(sample.get("mem_balloon_pct"))
    swapin_bps = _opt_float(sample.get("mem_swapin_rate_bps"))
    mem_state_raw = sample.get("host_memory_state")
    if any(v is not None for v in (balloon_pct, swapin_bps, mem_state_raw)):
        b_term = max(0.0, balloon_pct or 0.0) * 5.0
        s_term = min(100.0, max(0.0, swapin_bps or 0.0) / 10_485_760.0 * 100.0)
        st_weight = _MEM_STATE_WEIGHT.get(int(mem_state_raw), 0.0) if mem_state_raw is not None else 0.0
        psi["mem"] = round(min(100.0, max(b_term, s_term, st_weight)), 2)

    # --- Storage Proxy PSI (with APD 100% bypass of the >= 10 IOPS floor) ---
    paths_active = sample.get("paths_active")
    paths_dead = sample.get("paths_dead")
    ds_accessible = sample.get("datastore_accessible")
    apd_active = (
        (paths_active is not None and paths_dead is not None and int(paths_active) == 0 and int(paths_dead) > 0)
        or (ds_accessible is not None and int(ds_accessible) == 0)
    )
    if apd_active:
        psi["storage"] = 100.0
    else:
        total_iops = _opt_float(sample.get("storage_total_iops"))
        gavg_ms = _opt_float(sample.get("storage_gavg_ms"))
        vsan_lat_ms = _opt_float(sample.get("vsan_client_latency_ms"))
        eff_lat = max(v for v in (gavg_ms, vsan_lat_ms) if v is not None) if (gavg_ms is not None or vsan_lat_ms is not None) else None
        if eff_lat is not None and total_iops is not None:
            if total_iops >= LUN_IOPS_FLOOR:
                psi["storage"] = round(min(100.0, max(0.0, eff_lat) / 50.0 * 100.0), 2)
            else:
                psi["storage"] = 0.0
        elif vsan_lat_ms is not None and total_iops is None:
            psi["storage"] = round(min(100.0, max(0.0, vsan_lat_ms) / 50.0 * 100.0), 2)

    # --- Network / NSX Proxy PSI ---
    edge_max_core = _opt_float(sample.get("edge_dpdk_max_core_pct"))
    bfd_up = _opt_float(sample.get("bfd_tunnels_up"))
    bfd_down = _opt_float(sample.get("bfd_tunnels_down"))
    bfd_ratio: Optional[float] = None
    if bfd_up is not None or bfd_down is not None:
        tot = max(0.0, (bfd_up or 0.0) + (bfd_down or 0.0))
        bfd_ratio = (max(0.0, bfd_down or 0.0) / tot * 100.0) if tot > 0 else 0.0
    if edge_max_core is not None or bfd_ratio is not None:
        psi["net"] = round(min(100.0, max(edge_max_core or 0.0, bfd_ratio or 0.0)), 2)

    return psi, sources


def rollup_minute(minute_ts: int, verdicts: Sequence[IntervalVerdict]) -> MinuteRollup:
    """Roll up up to three 20-second ticks into a UTC minute with strict breach-first precedence.

    Precedence:
      1. IF bad_ticks >= 1     -> 'bad'     (verified breach is never hidden by missing ticks)
      2. ELSE IF unknown >= 2  -> 'unknown' (missing >1 of 3 ticks with no breach -> unknown)
      3. ELSE                  -> 'good'
    """
    bad = sum(1 for v in verdicts if v.state == "bad")
    unknown = sum(1 for v in verdicts if v.state == "unknown")
    missing_slots = max(0, 3 - len(verdicts))
    total_unknown = unknown + missing_slots
    known = len(verdicts) - unknown

    if bad >= 1:
        state = "bad"
    elif total_unknown >= 2:
        state = "unknown"
    else:
        state = "good"

    return MinuteRollup(
        minute_ts=minute_ts,
        state=state,
        known_ticks=known,
        bad_ticks=bad,
        unknown_ticks=total_unknown,
    )


class VmwareSloEngine:
    """Rolling 24-hour (4,320 x 20s ticks) Good-Minute SLO engine with zero-fill prohibited."""

    def __init__(self, *, window_ticks: int = 4320) -> None:
        self._window_ticks = max(3, int(window_ticks))
        self._history: Deque[IntervalVerdict] = deque(maxlen=self._window_ticks)
        self._consec_swapin = 0
        self._consec_net_drops = 0

    def evaluate_interval(self, ts: float, sample: Mapping[str, Any]) -> IntervalVerdict:
        bucket_ts = align_bucket_ts(ts)
        psi, sources = compute_proxy_psi(sample)

        # Interval staleness & reachability checks (never zero-fill)
        snapshot_age = _opt_float(sample.get("snapshot_age_sec"))
        responding = sample.get("responding", 1)
        stale_or_down = (
            (snapshot_age is not None and snapshot_age > STALE_THRESHOLD_SEC)
            or (responding is not None and int(responding) == 0)
        )
        if stale_or_down:
            self._consec_swapin = 0
            self._consec_net_drops = 0
            verdict = IntervalVerdict(
                bucket_ts=bucket_ts,
                state="unknown",
                breach_reasons=("telemetry_stale_or_unresponsive",),
                proxy_psi={"cpu": None, "mem": None, "storage": None, "net": None},
                source_flags=sources,
            )
            self._history.append(verdict)
            return verdict

        # Track consecutive ticks for swap-in and packet drops
        swapin_bps = _opt_float(sample.get("mem_swapin_rate_bps")) or 0.0
        self._consec_swapin = (self._consec_swapin + 1) if swapin_bps > 0.0 else 0

        net_drops = _opt_float(sample.get("net_drops_per_sec")) or 0.0
        self._consec_net_drops = (self._consec_net_drops + 1) if net_drops > 0.0 else 0

        reasons: List[str] = []

        # CPU Scheduler breaches
        ready = _opt_float(sample.get("cpu_ready_pct"))
        costop = _opt_float(sample.get("cpu_costop_pct"))
        maxlim = _opt_float(sample.get("cpu_maxlimited_pct"))
        if ready is not None and ready >= 10.0:
            reasons.append(f"cpu_ready_pct={ready:.1f}%")
        if costop is not None and costop >= 3.0:
            reasons.append(f"cpu_costop_pct={costop:.1f}%")
        if maxlim is not None and maxlim >= 5.0:
            reasons.append(f"cpu_maxlimited_pct={maxlim:.1f}%")

        # Memory Reclaim breaches
        balloon_pct = _opt_float(sample.get("mem_balloon_pct"))
        mem_state = sample.get("host_memory_state")
        if self._consec_swapin >= 2:
            reasons.append(f"mem_swapin_sustained={swapin_bps:.0f}B/s")
        if mem_state is not None and int(mem_state) >= 2:
            reasons.append(f"host_memory_state={int(mem_state)}")
        if balloon_pct is not None and balloon_pct >= 10.0:
            reasons.append(f"mem_balloon_pct={balloon_pct:.1f}%")

        # Storage / vSAN breaches
        paths_active = sample.get("paths_active")
        paths_dead = sample.get("paths_dead")
        ds_accessible = sample.get("datastore_accessible")
        free_pct = _opt_float(sample.get("datastore_free_pct"))
        total_iops = _opt_float(sample.get("storage_total_iops")) or 0.0
        gavg_ms = _opt_float(sample.get("storage_gavg_ms"))
        vsan_lat_ms = _opt_float(sample.get("vsan_client_latency_ms"))
        cmds_aborted = int(sample.get("commands_aborted") or 0)
        bus_resets = int(sample.get("bus_resets") or 0)
        vsan_congestion = int(sample.get("vsan_congestion_max") or 0)

        if paths_active is not None and paths_dead is not None and int(paths_active) == 0 and int(paths_dead) > 0:
            reasons.append("lun_all_paths_down")
        if ds_accessible is not None and int(ds_accessible) == 0:
            reasons.append("datastore_inaccessible")
        if total_iops >= LUN_IOPS_FLOOR and gavg_ms is not None and gavg_ms >= 25.0:
            reasons.append(f"lun_gavg_ms={gavg_ms:.1f}ms@{total_iops:.0f}iops")
        if cmds_aborted > 0:
            reasons.append(f"commands_aborted={cmds_aborted}")
        if bus_resets > 0:
            reasons.append(f"bus_resets={bus_resets}")
        if free_pct is not None and free_pct < 5.0:
            reasons.append(f"datastore_free_pct={free_pct:.1f}%")
        if vsan_congestion >= 50:
            reasons.append(f"vsan_congestion={vsan_congestion}")

        # Network & NSX breaches
        if sample.get("active_uplink_down"):
            reasons.append("nic_active_uplink_down")
        if self._consec_net_drops >= 2:
            reasons.append(f"net_drops_sustained={net_drops:.1f}/s")
        nsx_cp = str(sample.get("nsx_control_plane_status") or "UP").upper()
        if nsx_cp not in ("UP", "STABLE", "OK", ""):
            reasons.append(f"nsx_control_plane={nsx_cp}")
        if int(sample.get("bfd_tunnels_down") or 0) > 0:
            reasons.append(f"nsx_bfd_tunnels_down={int(sample['bfd_tunnels_down'])}")
        edge_max = _opt_float(sample.get("edge_dpdk_max_core_pct"))
        if edge_max is not None and edge_max >= 85.0:
            reasons.append(f"nsx_edge_dpdk_max_core={edge_max:.1f}%")
        if int(sample.get("bgp_peers_down") or 0) > 0:
            reasons.append(f"nsx_bgp_peers_down={int(sample['bgp_peers_down'])}")

        # Cluster HA / DRS control breaches
        if bool(sample.get("ha_enabled")):
            if int(sample.get("ha_failover_deficit") or 0) > 0:
                reasons.append(f"ha_failover_deficit={int(sample['ha_failover_deficit'])}")
            if int(sample.get("ha_isolated_hosts") or 0) > 0:
                reasons.append(f"ha_isolated_hosts={int(sample['ha_isolated_hosts'])}")
            hb = sample.get("ha_heartbeat_datastores")
            if hb is not None and int(hb) < 2:
                reasons.append(f"ha_heartbeat_datastores={int(hb)}")

        # Cohort host-rate quorum gate (pmvmcluster / pmvmfleet)
        active_hosts = sample.get("cohort_active_hosts")
        bad_hosts = sample.get("cohort_bad_hosts")
        if active_hosts is not None and bad_hosts is not None and int(active_hosts) > 0:
            act = int(active_hosts)
            bad_n = int(bad_hosts)
            rate = bad_n / act
            if (act < 20 and bad_n >= 1) or (act >= 20 and rate > 0.005):
                reasons.append(f"cohort_bad_hosts={bad_n}/{act}")

        # Determine interval state
        if reasons:
            state = "bad"
        elif bool(sample.get("host_perf_shed")) and not bool(sample.get("esxi_direct_available", True)) and psi["cpu"] is None:
            # Required CPU Proxy PSI is unavailable due to 429 shed + no direct 428 fallback
            state = "unknown"
            reasons.append("host_perf_shed_cpu_psi_unknown")
        elif all(v is None for v in psi.values()) and active_hosts is None:
            state = "unknown"
            reasons.append("all_sli_metrics_missing")
        else:
            state = "good"

        verdict = IntervalVerdict(
            bucket_ts=bucket_ts,
            state=state,
            breach_reasons=tuple(reasons),
            proxy_psi=psi,
            source_flags=sources,
        )
        self._history.append(verdict)
        return verdict

    def summarize_window(self, window: str = "15m") -> Dict[str, Any]:
        max_ticks = WINDOW_TICK_MAP.get(window, WINDOW_TICK_MAP["15m"])
        recent = list(self._history)[-max_ticks:]
        by_minute: Dict[int, List[IntervalVerdict]] = {}
        for v in recent:
            m_ts = (v.bucket_ts // 60) * 60
            by_minute.setdefault(m_ts, []).append(v)

        rollups = [rollup_minute(m_ts, by_minute[m_ts]) for m_ts in sorted(by_minute.keys())]
        good_m = sum(1 for r in rollups if r.state == "good")
        bad_m = sum(1 for r in rollups if r.state == "bad")
        unk_m = sum(1 for r in rollups if r.state == "unknown")
        known_m = good_m + bad_m
        total_m = known_m + unk_m

        yield_pct = round(good_m / known_m * 100.0, 2) if known_m > 0 else None
        coverage_pct = round(known_m / total_m * 100.0, 2) if total_m > 0 else 0.0
        unknown_pct = round(unk_m / total_m * 100.0, 2) if total_m > 0 else 100.0
        low_confidence = unknown_pct > 5.0

        latest = recent[-1] if recent else None
        if latest is None or latest.state == "unknown":
            verdict_label = "UNKNOWN"
        elif latest.state == "bad":
            severe = any(
                tag in reason
                for reason in latest.breach_reasons
                for tag in ("all_paths_down", "inaccessible", "isolated_hosts", "control_plane")
            )
            verdict_label = "FAILING" if severe else "IMPAIRED"
        elif bad_m > 0:
            verdict_label = "DEGRADED"
        else:
            verdict_label = "UNIMPAIRED"

        return {
            "window": window,
            "verdict": verdict_label,
            "good_minutes": good_m,
            "bad_minutes": bad_m,
            "unknown_minutes": unk_m,
            "yield_pct": yield_pct,
            "coverage_pct": coverage_pct,
            "unknown_pct": unknown_pct,
            "low_confidence": low_confidence,
            "latest_breach_reasons": list(latest.breach_reasons) if latest else [],
            "series": [
                {
                    "bucket_ts": v.bucket_ts,
                    "state": v.state,
                    "cpu": v.proxy_psi.get("cpu"),
                    "mem": v.proxy_psi.get("mem"),
                    "storage": v.proxy_psi.get("storage"),
                    "net": v.proxy_psi.get("net"),
                }
                for v in recent
            ],
        }
