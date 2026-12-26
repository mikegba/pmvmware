"""Single-pass G-test cohort attribution and Top-K culprit ranking for pmvmware."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

from .models import VmwareEntityRecord

_SINGLE_DIMS: Tuple[str, ...] = (
    "vcenter_id",
    "cluster_id",
    "esxi_host",
    "datastore_id",
    "hardware_sku",
    "esxi_build",
    "nsx_edge",
    "uplink",
    "nsx_tn_id",
    "site",
)

_PAIRWISE_DIMS: Tuple[Tuple[str, str], ...] = (
    ("cluster_id", "datastore_id"),
    ("esxi_build", "hardware_sku"),
    ("cluster_id", "nsx_edge"),
)


def _log_likelihood_g_test(a: int, b: int, c: int, d: int) -> Tuple[float, float]:
    """Compute 2x2 log-likelihood ratio G-statistic and 1-dof chi-square p-value."""
    n = a + b + c + d
    if n <= 0 or (a + c) == 0 or (b + d) == 0 or (a + b) == 0 or (c + d) == 0:
        return 0.0, 1.0

    row1 = a + b
    row2 = c + d
    col1 = a + c
    col2 = b + d

    expected = (
        (a, (row1 * col1) / n),
        (b, (row1 * col2) / n),
        (c, (row2 * col1) / n),
        (d, (row2 * col2) / n),
    )
    g = 0.0
    for obs, exp in expected:
        if obs > 0 and exp > 0:
            g += 2.0 * obs * math.log(obs / exp)
    g = max(0.0, g)
    p_val = math.erfc(math.sqrt(g / 2.0))
    return round(g, 3), p_val


def attribute_vmware_cohorts(
    entities: Sequence[VmwareEntityRecord],
    bad_entity_ids: Iterable[str],
    *,
    excluded_entity_ids: Iterable[str] = (),
) -> Dict[str, Any]:
    """Single-pass categorical G-test attribution aligned with pmfleet F-SLI-B4 runtime bounds.

    Classifies active breaches into:
      - 'NONE' (0 bad entities)
      - 'ISOLATED_OUTLIERS' (no statistically concentrated cohort factor)
      - 'CORRELATED_COHORT_INCIDENT' (bad_in_slice >= 2, risk_ratio >= 3.0, and p < 1e-2 or coverage >= 60.0%)
    """
    excluded = set(excluded_entity_ids)
    active = [e for e in entities if e.entity_id not in excluded]
    active_ids = {e.entity_id for e in active}
    bad_set = set(bad_entity_ids) & active_ids

    total_active = len(active)
    total_bad = len(bad_set)
    if total_bad == 0 or total_active == 0:
        return {
            "classification": "NONE",
            "scope": "Nominal Estate",
            "bad_count": 0,
            "active_count": total_active,
            "top_factors": [],
            "summary": "0 active entities breaching Good-Minute SLIs.",
        }

    attr_bad: Dict[str, int] = defaultdict(int)
    attr_total: Dict[str, int] = defaultdict(int)

    for rec in active:
        is_bad = rec.entity_id in bad_set
        flat = rec.all_index_tags()
        attrs: List[str] = []
        for dim in _SINGLE_DIMS:
            val = flat.get(dim)
            if val:
                attrs.append(f"{dim}={val}")
        for d1, d2 in _PAIRWISE_DIMS:
            v1, v2 = flat.get(d1), flat.get(d2)
            if v1 and v2:
                attrs.append(f"{d1}={v1} AND {d2}={v2}")
        for attr in attrs:
            attr_total[attr] += 1
            if is_bad:
                attr_bad[attr] += 1

    candidates: List[Dict[str, Any]] = []
    for attr, slice_total in attr_total.items():
        if slice_total == 0 or slice_total == total_active:
            continue
        a = attr_bad[attr]
        if a == 0:
            continue
        b = slice_total - a
        c = total_bad - a
        d = (total_active - slice_total) - c
        g_stat, p_val = _log_likelihood_g_test(a, b, c, d)
        in_rate = a / slice_total
        out_denom = total_active - slice_total
        out_rate = (c / out_denom) if out_denom > 0 else 0.0
        risk_ratio = (in_rate / out_rate) if out_rate > 0 else (in_rate * 20.0)
        coverage_pct = round(a / total_bad * 100.0, 1)
        candidates.append(
            {
                "attribute": attr,
                "bad_in_slice": a,
                "slice_total": slice_total,
                "slice_bad_pct": round(in_rate * 100.0, 1),
                "breach_coverage_pct": coverage_pct,
                "risk_ratio": round(risk_ratio, 2),
                "g_stat": g_stat,
                "p_value": round(p_val, 6),
            }
        )

    candidates.sort(
        key=lambda row: (
            1 if (row["bad_in_slice"] >= 2 and row["risk_ratio"] >= 3.0) else 0,
            row["g_stat"],
            row["risk_ratio"],
            row["breach_coverage_pct"],
        ),
        reverse=True,
    )

    top_factors = candidates[:5]
    best = top_factors[0] if top_factors else None

    if (
        best is not None
        and best["bad_in_slice"] >= 2
        and best["risk_ratio"] >= 3.0
        and (best["p_value"] < 1e-2 or best["breach_coverage_pct"] >= 60.0)
    ):
        classification = "CORRELATED_COHORT_INCIDENT"
        scope = "Systemic Cohort"
        summary = (
            f"Correlated Cohort Incident: {best['bad_in_slice']}/{total_bad} breaching entities "
            f"({best['breach_coverage_pct']}% coverage) share [{best['attribute']}] "
            f"(Risk Ratio {best['risk_ratio']}x, slice failure rate {best['slice_bad_pct']}%)."
        )
    else:
        classification = "ISOLATED_OUTLIERS"
        scope = "Localized Outliers"
        summary = (
            f"Localized Outlier Skew: {total_bad}/{total_active} entities breaching "
            "with no statistically concentrated cohort factor."
        )

    return {
        "classification": classification,
        "scope": scope,
        "bad_count": total_bad,
        "active_count": total_active,
        "top_factors": top_factors,
        "summary": summary,
    }


def rank_top_k_culprits(
    sample: Mapping[str, Any],
    *,
    k: int = 25,
) -> List[Dict[str, Any]]:
    """Rank bounded Top-K (K <= 25) culprits across VMs (428), LUNs (428), and NSX Edges (430)."""
    limit = max(1, min(25, int(k)))
    rows: List[Dict[str, Any]] = []

    for vm in sample.get("vms", ()):
        ready = float(vm.get("cpu_ready_pct") or 0.0)
        costop = float(vm.get("cpu_costop_pct") or 0.0)
        iops = float(vm.get("storage_read_iops") or 0.0) + float(vm.get("storage_write_iops") or 0.0)
        drops = float(vm.get("net_rx_dropped") or 0.0) + float(vm.get("net_tx_dropped") or 0.0)
        snap_age_h = float(vm.get("snapshot_oldest_age_seconds") or 0.0) / 3600.0
        score = max(ready, costop * 3.0, min(100.0, iops / 50.0), min(100.0, drops * 5.0))
        resource = "cpu"
        if min(100.0, iops / 50.0) > max(ready, costop * 3.0):
            resource = "storage"
        elif drops > 0 and min(100.0, drops * 5.0) >= score:
            resource = "net"
        rows.append(
            {
                "entity_type": "vm",
                "entity_id": str(vm.get("vm_name") or vm.get("vm_id") or "unknown-vm"),
                "parent_host": vm.get("esxi_host"),
                "cluster_id": vm.get("cluster_id"),
                "resource": resource,
                "score": round(score, 2),
                "metrics": {
                    "cpu_ready_pct": round(ready, 2),
                    "cpu_costop_pct": round(costop, 2),
                    "iops": round(iops, 1),
                    "net_drops": round(drops, 2),
                    "snapshot_count": int(vm.get("snapshot_count") or 0),
                    "snapshot_oldest_age_hours": round(snap_age_h, 1),
                    "datastore": str(vm.get("datastore") or ""),
                },
            }
        )

    for lun in sample.get("luns", ()):
        davg = max(float(lun.get("davg_read_ms") or 0.0), float(lun.get("davg_write_ms") or 0.0))
        kavg = max(float(lun.get("kavg_read_ms") or 0.0), float(lun.get("kavg_write_ms") or 0.0))
        gavg = max(float(lun.get("gavg_read_ms") or 0.0), float(lun.get("gavg_write_ms") or 0.0))
        iops = float(lun.get("read_iops") or 0.0) + float(lun.get("write_iops") or 0.0)
        paths_active = int(lun.get("paths_active") if lun.get("paths_active") is not None else 1)
        paths_dead = int(lun.get("paths_dead") or 0)
        if paths_active == 0 and paths_dead > 0:
            score = 100.0
        elif iops >= 10.0:
            score = min(100.0, gavg / 50.0 * 100.0)
        else:
            score = 0.0
        rows.append(
            {
                "entity_type": "lun",
                "entity_id": str(lun.get("lun_id") or "unknown-lun"),
                "parent_host": lun.get("esxi_host"),
                "cluster_id": lun.get("cluster_id"),
                "resource": "storage",
                "score": round(score, 2),
                "metrics": {
                    "davg_ms": round(davg, 2),
                    "kavg_ms": round(kavg, 2),
                    "gavg_ms": round(gavg, 2),
                    "iops": round(iops, 1),
                    "paths_active": paths_active,
                    "paths_dead": paths_dead,
                },
            }
        )

    for edge in sample.get("nsx_edges", ()):
        max_core = float(edge.get("cpu_max_core_pct") or 0.0)
        avg_core = float(edge.get("cpu_avg_core_pct") or 0.0)
        rows.append(
            {
                "entity_type": "nsx_edge",
                "entity_id": str(edge.get("edge_id") or "unknown-edge"),
                "parent_host": None,
                "cluster_id": edge.get("cluster_id"),
                "resource": "net",
                "score": round(max_core, 2),
                "metrics": {
                    "cpu_max_core_pct": round(max_core, 2),
                    "cpu_avg_core_pct": round(avg_core, 2),
                    "dpdk_skew_pct": round(max(0.0, max_core - avg_core), 2),
                    "mem_used_pct": round(float(edge.get("mem_used_pct") or 0.0), 2),
                },
            }
        )

    rows.sort(key=lambda item: (-float(item["score"]), item["entity_id"]))
    return rows[:limit]
