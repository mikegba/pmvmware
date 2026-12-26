"""Cross-layer NSX-to-vSphere join resolver and strict-precedence Dark-Host 6-bucket classifier."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Sequence

from .models import DarkHostCounts


def _normalize_host_key(name: str) -> str:
    cleaned = (name or "").strip().lower()
    if ":" in cleaned and not cleaned.endswith("]"):
        cleaned = cleaned.rsplit(":", 1)[0]
    return cleaned


def _shortname(fqdn: str) -> str:
    norm = _normalize_host_key(fqdn)
    return norm.split(".", 1)[0] if "." in norm else norm


def resolve_nsx_to_vsphere(
    nsx_nodes: Mapping[str, Mapping[str, Any]],
    vcenter_hosts: Mapping[str, Mapping[str, Any]],
    inventory_tags: Optional[Mapping[str, Mapping[str, str]]] = None,
) -> Dict[str, Dict[str, Optional[str]]]:
    """Anchor NSX (430) transport nodes to vSphere (429) hosts and clusters.

    Resolution priority:
    1. Additive 430 cold-cache metrics `host_fqdn` (10:59) and `compute_collection_id` (10:60).
    2. Lowercased FQDN / shortname normalization fallback against vCenter hosts (pre-uplift 430).
    3. Explicit inventory tags for bare-metal NSX Edge nodes (which have no vSphere compute_collection_id).
    """
    inv = inventory_tags or {}
    vc_by_fqdn: Dict[str, str] = {}
    vc_by_short: Dict[str, list[str]] = {}
    for host_key, hdata in vcenter_hosts.items():
        fqdn = _normalize_host_key(str(hdata.get("esxi_host") or host_key))
        vc_by_fqdn[fqdn] = host_key
        vc_by_short.setdefault(_shortname(fqdn), []).append(host_key)

    resolved: Dict[str, Dict[str, Optional[str]]] = {}
    for tn_id, tn in nsx_nodes.items():
        explicit_fqdn = _normalize_host_key(str(tn.get("host_fqdn") or ""))
        explicit_ccid = str(tn.get("compute_collection_id") or "").strip() or None
        matched_host_key: Optional[str] = None
        match_method = "unmatched"

        # 1. Exact 10:59 host_fqdn match
        if explicit_fqdn and explicit_fqdn in vc_by_fqdn:
            matched_host_key = vc_by_fqdn[explicit_fqdn]
            match_method = "nsx_10_59_fqdn"
        elif explicit_fqdn:
            short_hits = vc_by_short.get(_shortname(explicit_fqdn), [])
            if len(short_hits) == 1:
                matched_host_key = short_hits[0]
                match_method = "nsx_10_59_shortname"

        # 2. Fallback normalization on transport-node display name (older 430 builds)
        if matched_host_key is None:
            tn_norm = _normalize_host_key(tn_id)
            if tn_norm in vc_by_fqdn:
                matched_host_key = vc_by_fqdn[tn_norm]
                match_method = "fallback_fqdn"
            else:
                # Handle common `tn-<host>` prefix or bare shortname only when unambiguous
                cand = tn_norm[3:] if tn_norm.startswith("tn-") else tn_norm
                short_hits = vc_by_short.get(_shortname(cand), [])
                if len(short_hits) == 1:
                    matched_host_key = short_hits[0]
                    match_method = "fallback_shortname"

        cluster_id: Optional[str] = None
        esxi_host: Optional[str] = None
        if matched_host_key is not None:
            hdata = vcenter_hosts[matched_host_key]
            esxi_host = str(hdata.get("esxi_host") or matched_host_key)
            cluster_id = str(hdata.get("cluster_id") or hdata.get("cluster") or "") or None
        elif explicit_ccid:
            cluster_id = explicit_ccid

        # 3. Bare-metal Edge or explicit inventory tag fallback
        tn_inv = inv.get(tn_id.lower()) or (inv.get(explicit_fqdn) if explicit_fqdn else None) or {}
        if not cluster_id and tn_inv.get("cluster_id"):
            cluster_id = tn_inv["cluster_id"]
            if match_method == "unmatched":
                match_method = "inventory_tag"

        resolved[tn_id] = {
            "nsx_tn_id": tn_id,
            "esxi_host": esxi_host,
            "cluster_id": cluster_id,
            "compute_collection_id": explicit_ccid,
            "match_method": match_method,
        }
    return resolved


def classify_dark_host(
    host_sample: Mapping[str, Any],
    *,
    esxi_direct_available: Optional[bool] = None,
    stale_threshold_sec: float = 60.0,
) -> str:
    """Classify one ESXi host into one mutually exclusive Dark-Host bucket.

    Strict top-down precedence:
      1. stale_pmda      (stale telemetry invalidates all cached state fields)
      2. maintenance     (planned maintenance, excluded from SLO breach denominator)
      3. not_responding  (hostd / vpxa unresponsive)
      4. disconnected    (explicitly disconnected in vCenter)
      5. lockdown_limited (connected & fresh, but direct 428 polling disabled/blocked)
      6. reporting       (connected, fresh, active)
    """
    snapshot_age = host_sample.get("snapshot_age_sec")
    consec_fail = int(host_sample.get("poll_consecutive_failures") or 0)
    pmproxy_ok = host_sample.get("pmproxy_reachable", True)

    if (
        not pmproxy_ok
        or consec_fail >= 3
        or (snapshot_age is not None and float(snapshot_age) > stale_threshold_sec)
    ):
        return "stale_pmda"

    if bool(host_sample.get("maintenance_mode")):
        return "maintenance"

    conn_state = str(host_sample.get("connection_state") or "connected").strip()
    esxi_resp = host_sample.get("esxi_responding")
    if conn_state == "notResponding" or (esxi_resp is not None and int(esxi_resp) == 0):
        return "not_responding"

    if conn_state == "disconnected":
        return "disconnected"

    lockdown_mode = bool(host_sample.get("lockdown_mode"))
    if esxi_direct_available is False or (esxi_direct_available is None and lockdown_mode):
        return "lockdown_limited"

    return "reporting"


def summarize_dark_hosts(
    hosts: Sequence[Mapping[str, Any]],
    *,
    stale_threshold_sec: float = 60.0,
) -> DarkHostCounts:
    """Aggregate mutually exclusive Dark-Host counts; sum(buckets) == len(hosts)."""
    counts = {
        "stale_pmda": 0,
        "maintenance": 0,
        "not_responding": 0,
        "disconnected": 0,
        "lockdown_limited": 0,
        "reporting": 0,
    }
    for h in hosts:
        bucket = classify_dark_host(
            h,
            esxi_direct_available=h.get("esxi_direct_available"),
            stale_threshold_sec=stale_threshold_sec,
        )
        counts[bucket] += 1
    return DarkHostCounts(**counts)
