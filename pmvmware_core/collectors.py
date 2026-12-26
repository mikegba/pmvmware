"""Multi-scope telemetry hub coordinating pmesx, pmvmcluster, and pmvmfleet collectors."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from .attribution import attribute_vmware_cohorts, rank_top_k_culprits
from .culprit_store import CulpritStore
from .join_resolver import classify_dark_host, resolve_nsx_to_vsphere, summarize_dark_hosts
from .mock_scenarios import MockVmwareSource
from .models import CanonicalJoinKeys, VmwareEntityRecord
from .pmapi_client import ESXI_METRICS, NSX_METRICS, VCENTER_METRICS
from .pmapi_pool import BoundedPmapiPool
from .posture_bridge import (
    DEFAULT_KEV_CATALOG,
    DEFAULT_LIFECYCLE_CATALOG,
    evaluate_six_lens_posture,
    flatten_posture_for_pmdajson,
    load_json_catalog,
    write_posture_json_atomic,
)
from .sketches import CohortBitmapIndex, TDigest
from .slo_engine import VmwareSloEngine, compute_proxy_psi


class VmwareTelemetryHub:
    """Thread-safe telemetry engine backing /esx, /cluster, and /fleet scopes."""

    def __init__(
        self,
        *,
        mock_source: Optional[MockVmwareSource] = None,
        pmapi_pool: Optional[BoundedPmapiPool] = None,
        culprit_db: Optional[Path] = None,
        posture_out: Optional[Path] = None,
        lifecycle_catalog_path: Optional[Path] = None,
        kev_catalog_path: Optional[Path] = None,
        tick_seconds: int = 20,
    ) -> None:
        self._mock_source = mock_source
        self._pmapi_pool = pmapi_pool
        self._culprit_store = CulpritStore(db_path=culprit_db)
        self._posture_out = Path(posture_out) if posture_out else None
        self._lifecycle_catalog = load_json_catalog(lifecycle_catalog_path or DEFAULT_LIFECYCLE_CATALOG)
        self._kev_catalog = load_json_catalog(kev_catalog_path or DEFAULT_KEV_CATALOG)
        self._tick_seconds = max(1, int(tick_seconds))

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._esx_engines: Dict[str, VmwareSloEngine] = {}
        self._cluster_engines: Dict[str, VmwareSloEngine] = {}
        self._fleet_engine = VmwareSloEngine()
        self._bitmap = CohortBitmapIndex()

        self._latest_raw: Optional[Dict[str, Any]] = None
        self._latest_entities: List[VmwareEntityRecord] = []
        self._latest_bad_ids: List[str] = []
        self._latest_maint_ids: List[str] = []
        self._latest_posture_flat: Dict[str, Any] = {}
        self._latest_nsx_joins: Dict[str, Dict[str, Optional[str]]] = {}

        if self._mock_source is not None:
            # Seed initial ticks so default 15m charts render populated on first load
            for _ in range(4):
                self.poll_once()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="pmvmware-poller", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._pmapi_pool is not None:
            self._pmapi_pool.close_all()
        self._culprit_store.close()

    def _run_loop(self) -> None:
        while not self._stop_event.wait(timeout=self._tick_seconds):
            try:
                self.poll_once()
            except Exception:
                pass

    def poll_once(self) -> Optional[Dict[str, Any]]:
        if self._mock_source is not None:
            raw = self._mock_source.next_tick()
        else:
            raw = self._poll_live_pmapi()
        if raw is None:
            return None
        self._ingest_raw(raw)
        return raw

    def _poll_live_pmapi(self) -> Optional[Dict[str, Any]]:
        """Fetch live 429 (vCenter), 430 (NSX), and 428 (ESXi) metrics via BoundedPmapiPool."""
        now_ts = (int(time.time()) // 20) * 20
        raw: Dict[str, Any] = {
            "bucket_ts": now_ts,
            "tick": 0,
            "scenario": "live_pmapi",
            "vcenter_responding": 0,
            "vcenter_poll_latency_sec": 0.0,
            "vcenter_snapshot_age_sec": 999.0,
            "host_perf_shed": False,
            "cert_expiry_days": None,
            "active_alarms_red": 0,
            "nsx": {
                "control_plane_status": "UNKNOWN",
                "bfd_tunnels_up": 0,
                "bfd_tunnels_down": 0,
                "bgp_peers_down": 0,
                "edges": [],
                "transport_nodes": {},
            },
            "clusters": [],
            "hosts": [],
            "datastores": [],
            "luns": [],
            "vms": [],
        }
        if self._pmapi_pool is None:
            return raw

        targets = self._pmapi_pool._allowlist.exact_targets
        if not targets:
            return raw

        def _inst_map(val: Any) -> Dict[str, Any]:
            return val if isinstance(val, dict) else {}

        seen_host_ids: set[str] = set()
        seen_cluster_ids: set[str] = set()
        seen_edge_ids: set[str] = set()

        for target in targets:
            tags = self._pmapi_pool._allowlist.tags_for(target)
            role = (tags.get("role") or "").lower()
            try:
                client = self._pmapi_pool.acquire(target)
            except (PermissionError, ValueError):
                continue

            # Domain 429 (vCenter)
            if role in ("", "vcenter", "vcsa"):
                vc = client.fetch_metrics(VCENTER_METRICS)
                if vc.get("nextgen_vmware_vcenter.api.responding") is not None:
                    raw["vcenter_responding"] = int(vc["nextgen_vmware_vcenter.api.responding"] or 0)
                    raw["vcenter_poll_latency_sec"] = float(vc.get("nextgen_vmware_vcenter.poll.latency_sec") or 0.0)
                    raw["vcenter_snapshot_age_sec"] = float(vc.get("nextgen_vmware_vcenter.poll.snapshot_age_sec") or 0.0)
                    raw["host_perf_shed"] = bool(vc.get("nextgen_vmware_vcenter.poll.host_perf_shed"))
                    raw["cert_expiry_days"] = vc.get("nextgen_vmware_vcenter.posture.cert_expiry_days")
                    raw["active_alarms_red"] = int(vc.get("nextgen_vmware_vcenter.posture.active_alarms_red") or 0)

                    h_cpu = _inst_map(vc.get("nextgen_vmware_vcenter.host.cpu.usage_percent"))
                    h_ready = _inst_map(vc.get("nextgen_vmware_vcenter.host.cpu.ready_pct"))
                    h_costop = _inst_map(vc.get("nextgen_vmware_vcenter.host.cpu.costop_pct"))
                    h_mem = _inst_map(vc.get("nextgen_vmware_vcenter.host.mem.usage_percent"))
                    h_conn = _inst_map(vc.get("nextgen_vmware_vcenter.host.connection_state"))
                    h_maint = _inst_map(vc.get("nextgen_vmware_vcenter.host.maintenance_mode"))
                    h_sku = _inst_map(vc.get("nextgen_vmware_vcenter.host.hardware.sku"))
                    h_build = _inst_map(vc.get("nextgen_vmware_vcenter.host.build"))
                    h_cl = _inst_map(vc.get("nextgen_vmware_vcenter.host.cluster"))
                    h_fdm = _inst_map(vc.get("nextgen_vmware_vcenter.host.ha_fdm_state"))
                    vc_id = tags.get("vcenter_id") or target

                    for h_inst in sorted(set(h_cpu.keys()) | set(h_conn.keys())):
                        eid_key = f"{vc_id}::{h_inst}"
                        if eid_key in seen_host_ids:
                            continue
                        seen_host_ids.add(eid_key)
                        htags = self._pmapi_pool._allowlist.tags_for(h_inst)
                        raw["hosts"].append(
                            {
                                "entity_id": eid_key,
                                "esxi_host": h_inst,
                                "cluster_id": str(h_cl.get(h_inst) or htags.get("cluster_id") or "default"),
                                "vcenter_id": vc_id,
                                "datastore_id": htags.get("datastore_id", ""),
                                "nsx_tn_id": htags.get("nsx_tn_id", ""),
                                "nsx_edge": htags.get("nsx_edge", ""),
                                "uplink": htags.get("uplink", ""),
                                "hardware_sku": str(h_sku.get(h_inst) or "unknown"),
                                "esxi_build": str(h_build.get(h_inst) or ""),
                                "site": htags.get("site") or tags.get("site", ""),
                                "connection_state": str(h_conn.get(h_inst) or "connected"),
                                "maintenance_mode": bool(h_maint.get(h_inst)),
                                "esxi_responding": 1,
                                "esxi_direct_available": self._pmapi_pool._allowlist.is_allowed(h_inst),
                                "lockdown_mode": False,
                                "ssh_enabled": False,
                                "ha_fdm_state": int(h_fdm.get(h_inst) or 0),
                                "snapshot_age_sec": raw["vcenter_snapshot_age_sec"],
                                "poll_consecutive_failures": int(vc.get("nextgen_vmware_vcenter.poll.consecutive_failures") or 0),
                                "host_perf_shed": raw["host_perf_shed"],
                                "cpu_usage_pct": h_cpu.get(h_inst),
                                "cpu_ready_pct": h_ready.get(h_inst),
                                "cpu_costop_pct": h_costop.get(h_inst),
                                "mem_usage_pct": h_mem.get(h_inst),
                                "storage_gavg_ms": None,
                                "storage_total_iops": None,
                            }
                        )

                    cl_ha_en = _inst_map(vc.get("nextgen_vmware_vcenter.cluster.ha.enabled"))
                    cl_def = _inst_map(vc.get("nextgen_vmware_vcenter.cluster.ha.failover_deficit"))
                    cl_iso = _inst_map(vc.get("nextgen_vmware_vcenter.cluster.ha.isolated_hosts"))
                    cl_hb = _inst_map(vc.get("nextgen_vmware_vcenter.cluster.ha.heartbeat_datastores"))
                    cl_drs = _inst_map(vc.get("nextgen_vmware_vcenter.cluster.drs.score_pct"))
                    cl_vmot = _inst_map(vc.get("nextgen_vmware_vcenter.cluster.drs.vmotion.active"))
                    cl_vsan = _inst_map(vc.get("nextgen_vmware_vcenter.vsan.cluster.enabled"))
                    cl_vsan_st = _inst_map(vc.get("nextgen_vmware_vcenter.vsan.cluster.health_status"))
                    for cid in sorted(set(cl_ha_en.keys()) | set(cl_def.keys())):
                        if cid in seen_cluster_ids:
                            continue
                        seen_cluster_ids.add(cid)
                        raw["clusters"].append(
                            {
                                "cluster_id": cid,
                                "vcenter_id": vc_id,
                                "ha_enabled": bool(cl_ha_en.get(cid, 1)),
                                "ha_failover_deficit": int(cl_def.get(cid) or 0),
                                "ha_isolated_hosts": int(cl_iso.get(cid) or 0),
                                "ha_heartbeat_datastores": int(cl_hb.get(cid) if cl_hb.get(cid) is not None else 2),
                                "drs_enabled": True,
                                "drs_score_pct": cl_drs.get(cid),
                                "drs_active_vmotions": int(cl_vmot.get(cid) or 0),
                                "vsan_enabled": bool(cl_vsan.get(cid)),
                                "vsan_health_status": str(cl_vsan_st.get(cid) or "green"),
                                "vsan_resync_objects": 0,
                                "vsan_resync_eta_sec": 0,
                                "vsan_congestion_max": 0,
                            }
                        )

            # Domain 430 (NSX)
            if role in ("", "nsx", "vcenter"):
                nsx_m = client.fetch_metrics(NSX_METRICS)
                if nsx_m.get("nextgen_vmware_nsx.api.responding") is not None:
                    raw["nsx"]["control_plane_status"] = str(
                        nsx_m.get("nextgen_vmware_nsx.cluster.control_plane.status_label") or "UP"
                    )
                    raw["nsx"]["bfd_tunnels_up"] = int(nsx_m.get("nextgen_vmware_nsx.fabric.bfd.tunnels_up") or 0)
                    raw["nsx"]["bfd_tunnels_down"] = int(nsx_m.get("nextgen_vmware_nsx.fabric.bfd.tunnels_down") or 0)
                    bgp_est = _inst_map(nsx_m.get("nextgen_vmware_nsx.routing.bgp.neighbor.established"))
                    raw["nsx"]["bgp_peers_down"] = sum(1 for v in bgp_est.values() if int(v or 0) == 0)

                    tn_fqdn = _inst_map(nsx_m.get("nextgen_vmware_nsx.transport_node.host_fqdn"))
                    tn_ccid = _inst_map(nsx_m.get("nextgen_vmware_nsx.transport_node.compute_collection_id"))
                    tn_st = _inst_map(nsx_m.get("nextgen_vmware_nsx.transport_node.status_label"))
                    for tn_id in sorted(set(tn_st.keys()) | set(tn_fqdn.keys())):
                        raw["nsx"]["transport_nodes"][tn_id] = {
                            "host_fqdn": str(tn_fqdn.get(tn_id) or ""),
                            "compute_collection_id": str(tn_ccid.get(tn_id) or ""),
                            "status_label": str(tn_st.get(tn_id) or "UP"),
                        }

                    edge_max = _inst_map(nsx_m.get("nextgen_vmware_nsx.edge.node.datapath.cpu_max_core_pct"))
                    edge_avg = _inst_map(nsx_m.get("nextgen_vmware_nsx.edge.node.datapath.cpu_avg_core_pct"))
                    edge_mem = _inst_map(nsx_m.get("nextgen_vmware_nsx.edge.node.mem_used_pct"))
                    for eid in sorted(edge_max.keys()):
                        if eid in seen_edge_ids:
                            continue
                        seen_edge_ids.add(eid)
                        raw["nsx"]["edges"].append(
                            {
                                "edge_id": eid,
                                "cpu_max_core_pct": float(edge_max.get(eid) or 0.0),
                                "cpu_avg_core_pct": float(edge_avg.get(eid) or 0.0),
                                "mem_used_pct": float(edge_mem.get(eid) or 0.0),
                            }
                        )

            # Domain 428 (Direct ESXi)
            if role in ("", "esxi"):
                esx_m = client.fetch_metrics(ESXI_METRICS)
                if esx_m.get("nextgen_vmware_esxi.esxi.responding") is not None:
                    vm_ready = _inst_map(esx_m.get("nextgen_vmware_esxi.vm.cpu.ready_pct"))
                    vm_costop = _inst_map(esx_m.get("nextgen_vmware_esxi.vm.cpu.costop_pct"))
                    vm_riops = _inst_map(esx_m.get("nextgen_vmware_esxi.vm.storage.read_iops"))
                    vm_wiops = _inst_map(esx_m.get("nextgen_vmware_esxi.vm.storage.write_iops"))
                    vm_snap = _inst_map(esx_m.get("nextgen_vmware_esxi.vm.snapshot.oldest_age_seconds"))
                    vm_ds = _inst_map(esx_m.get("nextgen_vmware_esxi.vm.datastore"))
                    for vid in sorted(vm_ready.keys()):
                        raw["vms"].append(
                            {
                                "vm_id": vid,
                                "vm_name": vid,
                                "esxi_host": target,
                                "cluster_id": tags.get("cluster_id", ""),
                                "cpu_ready_pct": float(vm_ready.get(vid) or 0.0),
                                "cpu_costop_pct": float(vm_costop.get(vid) or 0.0),
                                "storage_read_iops": float(vm_riops.get(vid) or 0.0),
                                "storage_write_iops": float(vm_wiops.get(vid) or 0.0),
                                "snapshot_oldest_age_seconds": int(vm_snap.get(vid) or 0),
                                "datastore": str(vm_ds.get(vid) or ""),
                            }
                        )

        return raw

    def _ingest_raw(self, raw: Dict[str, Any]) -> None:
        ts = int(raw["bucket_ts"])
        hosts = raw.get("hosts", [])
        clusters = raw.get("clusters", [])
        nsx = raw.get("nsx", {})

        vcenter_host_map = {str(h["esxi_host"]): h for h in hosts}
        inv_tags = self._pmapi_pool._allowlist.all_tags if self._pmapi_pool else {}
        nsx_joins = resolve_nsx_to_vsphere(nsx.get("transport_nodes") or {}, vcenter_host_map, inv_tags)

        entities: List[VmwareEntityRecord] = []
        bad_entity_ids: List[str] = []
        maint_entity_ids: List[str] = []

        # 1. Evaluate each ESXi host on its 20s SLO engine
        for h in hosts:
            fqdn = str(h["esxi_host"])
            engine = self._esx_engines.setdefault(fqdn, VmwareSloEngine())
            verdict = engine.evaluate_interval(ts, h)
            h["verdict_state"] = verdict.state
            h["proxy_psi"] = verdict.proxy_psi
            h["breach_reasons"] = list(verdict.breach_reasons)
            h["dark_bucket"] = classify_dark_host(
                h,
                esxi_direct_available=h.get("esxi_direct_available"),
            )

            rec = VmwareEntityRecord(
                entity_id=str(h["entity_id"]),
                entity_type="esxi_host",
                keys=CanonicalJoinKeys(
                    esxi_host=fqdn,
                    cluster_id=str(h.get("cluster_id") or ""),
                    vcenter_id=str(h.get("vcenter_id") or ""),
                    datastore_id=str(h.get("datastore_id") or ""),
                    nsx_tn_id=str(h.get("nsx_tn_id") or ""),
                ),
                tags={
                    "hardware_sku": str(h.get("hardware_sku") or ""),
                    "esxi_build": str(h.get("esxi_build") or ""),
                    "nsx_edge": str(h.get("nsx_edge") or ""),
                    "uplink": str(h.get("uplink") or ""),
                    "site": str(h.get("site") or ""),
                },
            )
            entities.append(rec)
            if h["dark_bucket"] == "maintenance":
                maint_entity_ids.append(rec.entity_id)
            elif verdict.state == "bad":
                bad_entity_ids.append(rec.entity_id)

        # 2. Evaluate each cluster on its 20s SLO engine
        for cl in clusters:
            cid = str(cl["cluster_id"])
            cl_hosts = [h for h in hosts if h.get("cluster_id") == cid]
            active_hosts = [h for h in cl_hosts if h.get("dark_bucket") != "maintenance"]
            bad_hosts = [h for h in active_hosts if h.get("verdict_state") == "bad"]

            max_ready = max((h["cpu_ready_pct"] for h in active_hosts if h.get("cpu_ready_pct") is not None), default=None)
            max_costop = max((h["cpu_costop_pct"] for h in active_hosts if h.get("cpu_costop_pct") is not None), default=None)
            max_gavg = max((h["storage_gavg_ms"] for h in active_hosts if h.get("storage_gavg_ms") is not None), default=None)
            any_apd = any((h.get("paths_active") == 0 and (h.get("paths_dead") or 0) > 0) for h in active_hosts)
            any_ds_down = any(h.get("datastore_accessible") == 0 for h in active_hosts)

            cl_sample = {
                "responding": raw.get("vcenter_responding", 1),
                "snapshot_age_sec": raw.get("vcenter_snapshot_age_sec", 12.0),
                "host_perf_shed": raw.get("host_perf_shed", False),
                "esxi_direct_available": any(h.get("esxi_direct_available") for h in active_hosts),
                "cpu_ready_pct": max_ready,
                "cpu_costop_pct": max_costop,
                "storage_gavg_ms": max_gavg,
                "storage_total_iops": 0.0 if any_apd else 200.0,
                "paths_active": 0 if any_apd else 4,
                "paths_dead": 2 if any_apd else 0,
                "datastore_accessible": 0 if any_ds_down else 1,
                "vsan_enabled": cl.get("vsan_enabled", False),
                "vsan_congestion_max": cl.get("vsan_congestion_max", 0),
                "vsan_client_latency_ms": max(
                    (h.get("vsan_client_latency_ms", 0.0) for h in active_hosts),
                    default=0.0,
                )
                if cl.get("vsan_enabled")
                else None,
                "ha_enabled": cl.get("ha_enabled", True),
                "ha_failover_deficit": cl.get("ha_failover_deficit", 0),
                "ha_isolated_hosts": cl.get("ha_isolated_hosts", 0),
                "ha_heartbeat_datastores": cl.get("ha_heartbeat_datastores", 2),
                "cohort_active_hosts": len(active_hosts),
                "cohort_bad_hosts": len(bad_hosts),
            }
            c_eng = self._cluster_engines.setdefault(cid, VmwareSloEngine())
            c_eng.evaluate_interval(ts, cl_sample)

        # 3. Evaluate estate-wide fleet SLO
        active_all = [h for h in hosts if h.get("dark_bucket") != "maintenance"]
        bad_all = [h for h in active_all if h.get("verdict_state") == "bad"]
        edges = nsx.get("edges") or []
        max_edge_core = max((float(e.get("cpu_max_core_pct") or 0.0) for e in edges), default=None)
        fleet_sample = {
            "responding": raw.get("vcenter_responding", 1),
            "snapshot_age_sec": raw.get("vcenter_snapshot_age_sec", 12.0),
            "host_perf_shed": raw.get("host_perf_shed", False),
            "esxi_direct_available": any(h.get("esxi_direct_available") for h in active_all),
            "cpu_ready_pct": max((h["cpu_ready_pct"] for h in active_all if h.get("cpu_ready_pct") is not None), default=None),
            "nsx_control_plane_status": nsx.get("control_plane_status", "UP"),
            "bfd_tunnels_up": nsx.get("bfd_tunnels_up", 0),
            "bfd_tunnels_down": nsx.get("bfd_tunnels_down", 0),
            "edge_dpdk_max_core_pct": max_edge_core,
            "bgp_peers_down": nsx.get("bgp_peers_down", 0),
            "ha_enabled": True,
            "ha_failover_deficit": sum(int(c.get("ha_failover_deficit") or 0) for c in clusters),
            "ha_isolated_hosts": sum(int(c.get("ha_isolated_hosts") or 0) for c in clusters),
            "ha_heartbeat_datastores": min((int(c.get("ha_heartbeat_datastores") or 2) for c in clusters), default=2),
            "cohort_active_hosts": len(active_all),
            "cohort_bad_hosts": len(bad_all),
        }
        fleet_verdict = self._fleet_engine.evaluate_interval(ts, fleet_sample)

        # 4. Record Top-K Plane B culprits
        top_culprits = rank_top_k_culprits(
            {"vms": raw.get("vms") or [], "luns": raw.get("luns") or [], "nsx_edges": edges},
            k=25,
        )
        self._culprit_store.record(ts, "fleet", top_culprits)
        self._culprit_store.record(ts, "cluster", top_culprits)
        self._culprit_store.record(ts, "esx", [c for c in top_culprits if c["entity_type"] in ("vm", "lun")])

        # 5. Evaluate Plane C Six-Lens posture
        max_snap_age = max((int(v.get("snapshot_oldest_age_seconds") or 0) for v in raw.get("vms") or []), default=0)
        vsan_worst = "red" if any(c.get("vsan_health_status") == "red" for c in clusters) else (
            "yellow" if any(c.get("vsan_health_status") == "yellow" for c in clusters) else "green"
        )
        posture = evaluate_six_lens_posture(
            lens1_verdict=fleet_verdict.state if fleet_verdict.state != "good" else "UNIMPAIRED",
            hosts=hosts,
            ha_failover_deficit=sum(int(c.get("ha_failover_deficit") or 0) for c in clusters),
            ha_heartbeat_datastores=min((int(c.get("ha_heartbeat_datastores") or 2) for c in clusters), default=2),
            vsan_health_status=vsan_worst,
            cert_expiry_days=raw.get("cert_expiry_days"),
            active_alarms_red=int(raw.get("active_alarms_red") or 0),
            max_snapshot_age_sec=max_snap_age,
            poll_consecutive_failures=0 if raw.get("vcenter_responding", 1) else 3,
            max_snapshot_age_poll_sec=float(raw.get("vcenter_snapshot_age_sec") or 0.0),
            host_perf_shed=bool(raw.get("host_perf_shed")),
            lifecycle_catalog=self._lifecycle_catalog,
            kev_catalog=self._kev_catalog,
            now_ts=ts,
        )
        posture_flat = flatten_posture_for_pmdajson(posture)
        if self._posture_out is not None:
            write_posture_json_atomic(posture, self._posture_out)

        with self._lock:
            self._latest_raw = raw
            self._latest_entities = entities
            self._latest_bad_ids = bad_entity_ids
            self._latest_maint_ids = maint_entity_ids
            self._latest_posture_flat = posture_flat
            self._latest_nsx_joins = nsx_joins
            self._bitmap.rebuild(entities)

    def _ribbons_for_hosts(self, host_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        cpu_td = TDigest()
        stor_td = TDigest()
        mem_td = TDigest()
        for h in host_rows:
            if h.get("dark_bucket") == "maintenance":
                continue
            psi = h.get("proxy_psi") or {}
            cpu_td.add(psi.get("cpu"))
            stor_td.add(h.get("storage_gavg_ms"))
            mem_td.add(h.get("mem_balloon_pct"))
        return {
            "cpu_psi": cpu_td.ribbon(axis_max=50.0),
            "storage_ms": stor_td.ribbon(axis_max=50.0),
            "mem_balloon": mem_td.ribbon(axis_max=25.0),
        }

    def get_esx_snapshot(self, host: Optional[str] = None, window: str = "15m") -> Dict[str, Any]:
        with self._lock:
            raw = self._latest_raw or {}
            hosts = raw.get("hosts") or []
            selected = None
            if host:
                for h in hosts:
                    if str(h.get("esxi_host")).lower() == host.lower():
                        selected = h
                        break
            if selected is None and hosts:
                selected = next((h for h in hosts if h["esxi_host"] == "esxi-m2-04.prod.local"), hosts[0])

            fqdn = str(selected["esxi_host"]) if selected else (host or "unknown")
            engine = self._esx_engines.get(fqdn)
            slo_summary = engine.summarize_window(window) if engine else VmwareSloEngine().summarize_window(window)
            psi_vals, _ = compute_proxy_psi(selected or {})
            luns = [l for l in (raw.get("luns") or []) if l.get("esxi_host") == fqdn]
            return {
                "schema": "pmvmware.esx.v1",
                "ts": int(raw.get("bucket_ts") or time.time()),
                "host": fqdn,
                "window": window,
                "slo": {k: slo_summary[k] for k in ("verdict", "good_minutes", "bad_minutes", "unknown_minutes", "yield_pct", "coverage_pct", "latest_breach_reasons")},
                "proxy_psi": {
                    res: {"value": psi_vals[res], "source": "MODELLED"}
                    for res in ("cpu", "mem", "storage", "net")
                },
                "series": slo_summary["series"],
                "pcpu_skew": list((selected or {}).get("pcpu_utilization") or []),
                "numa_local_pct": list((selected or {}).get("numa_local_mem_pct") or []),
                "nics": list((selected or {}).get("nics") or []),
                "luns": luns,
                "posture": dict(self._latest_posture_flat),
                "watchdog": {
                    "poll_latency_sec": float(raw.get("vcenter_poll_latency_sec") or 0.0),
                    "snapshot_age_sec": float((selected or {}).get("snapshot_age_sec") or 0.0),
                    "host_perf_shed": bool(raw.get("host_perf_shed")),
                    "pool": self._pmapi_pool.stats() if self._pmapi_pool else {"active_contexts": 0, "max_contexts": 32},
                },
            }

    def get_cluster_snapshot(self, cluster_id: Optional[str] = None, window: str = "15m") -> Dict[str, Any]:
        with self._lock:
            raw = self._latest_raw or {}
            clusters = raw.get("clusters") or []
            cl = None
            if cluster_id:
                for c in clusters:
                    if str(c.get("cluster_id")).lower() == cluster_id.lower():
                        cl = c
                        break
            if cl is None and clusters:
                cl = clusters[0]
            cid = str(cl["cluster_id"]) if cl else (cluster_id or "unknown")
            cl_hosts = [h for h in (raw.get("hosts") or []) if h.get("cluster_id") == cid]
            cl_entities = [e for e in self._latest_entities if e.keys.cluster_id == cid]

            eng = self._cluster_engines.get(cid)
            slo_summary = eng.summarize_window(window) if eng else VmwareSloEngine().summarize_window(window)
            dark = summarize_dark_hosts(cl_hosts)
            attr = attribute_vmware_cohorts(
                cl_entities,
                self._latest_bad_ids,
                excluded_entity_ids=self._latest_maint_ids,
            )
            cl_ds = [d for d in (raw.get("datastores") or []) if d.get("cluster_id") == cid]
            return {
                "schema": "pmvmware.cluster.v1",
                "ts": int(raw.get("bucket_ts") or time.time()),
                "cluster_id": cid,
                "window": window,
                "slo": {k: slo_summary[k] for k in ("verdict", "good_minutes", "bad_minutes", "unknown_minutes", "yield_pct", "coverage_pct", "latest_breach_reasons")},
                "series": slo_summary["series"],
                "dark_hosts": dark.to_dict(),
                "ha": {
                    "enabled": bool((cl or {}).get("ha_enabled", True)),
                    "failover_deficit": int((cl or {}).get("ha_failover_deficit") or 0),
                    "isolated_hosts": int((cl or {}).get("ha_isolated_hosts") or 0),
                    "heartbeat_datastores": int((cl or {}).get("ha_heartbeat_datastores") or 0),
                },
                "drs": {
                    "enabled": bool((cl or {}).get("drs_enabled", True)),
                    "score_pct": (cl or {}).get("drs_score_pct"),
                    "active_vmotions": int((cl or {}).get("drs_active_vmotions") or 0),
                },
                "vsan": {
                    "enabled": bool((cl or {}).get("vsan_enabled", False)),
                    "health_status": str((cl or {}).get("vsan_health_status") or "green"),
                    "resync_objects": int((cl or {}).get("vsan_resync_objects") or 0),
                    "resync_eta_sec": int((cl or {}).get("vsan_resync_eta_sec") or 0),
                    "congestion_max": int((cl or {}).get("vsan_congestion_max") or 0),
                },
                "datastores": cl_ds,
                "ribbons": self._ribbons_for_hosts(cl_hosts),
                "attribution": attr,
                "hosts": [
                    {
                        "esxi_host": h["esxi_host"],
                        "hardware_sku": h["hardware_sku"],
                        "esxi_build": h["esxi_build"],
                        "dark_bucket": h["dark_bucket"],
                        "verdict_state": h.get("verdict_state"),
                        "cpu_psi": (h.get("proxy_psi") or {}).get("cpu"),
                        "storage_gavg_ms": h.get("storage_gavg_ms"),
                        "esxi_direct_available": h.get("esxi_direct_available", True),
                    }
                    for h in cl_hosts
                ],
                "posture": dict(self._latest_posture_flat),
                "watchdog": {
                    "poll_latency_sec": float(raw.get("vcenter_poll_latency_sec") or 0.0),
                    "snapshot_age_sec": float(raw.get("vcenter_snapshot_age_sec") or 0.0),
                    "host_perf_shed": bool(raw.get("host_perf_shed")),
                    "pool": self._pmapi_pool.stats() if self._pmapi_pool else {"active_contexts": 0, "max_contexts": 32},
                },
            }

    def get_fleet_summary(
        self,
        window: str = "15m",
        filters: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            raw = self._latest_raw or {}
            hosts = raw.get("hosts") or []
            if filters:
                matched_ids = set(self._bitmap.filter_ids(filters))
                filtered_hosts = [h for h in hosts if h["entity_id"] in matched_ids]
                filtered_entities = [e for e in self._latest_entities if e.entity_id in matched_ids]
            else:
                filtered_hosts = list(hosts)
                filtered_entities = list(self._latest_entities)

            slo_summary = self._fleet_engine.summarize_window(window)
            dark = summarize_dark_hosts(filtered_hosts)
            attr = attribute_vmware_cohorts(
                filtered_entities,
                self._latest_bad_ids,
                excluded_entity_ids=self._latest_maint_ids,
            )
            nsx = raw.get("nsx") or {}
            return {
                "schema": "pmfleet.summary.v1",
                "ts": int(raw.get("bucket_ts") or time.time()),
                "window": window,
                "fleet_slo": {k: slo_summary[k] for k in ("verdict", "good_minutes", "bad_minutes", "unknown_minutes", "yield_pct", "coverage_pct", "latest_breach_reasons")},
                "series": slo_summary["series"],
                "dark_hosts": dark.to_dict(),
                "ribbons": self._ribbons_for_hosts(filtered_hosts),
                "attribution": attr,
                "slices": self._bitmap.available_slices(),
                "nsx": {
                    "control_plane_status": nsx.get("control_plane_status", "UP"),
                    "bfd_tunnels_up": int(nsx.get("bfd_tunnels_up") or 0),
                    "bfd_tunnels_down": int(nsx.get("bfd_tunnels_down") or 0),
                    "edges": list(nsx.get("edges") or []),
                    "bgp_peers_down": int(nsx.get("bgp_peers_down") or 0),
                    "joined_transport_nodes": len(self._latest_nsx_joins),
                },
                "clusters": list(raw.get("clusters") or []),
                "posture_summary": dict(self._latest_posture_flat),
                "watchdog": {
                    "poll_latency_sec": float(raw.get("vcenter_poll_latency_sec") or 0.0),
                    "snapshot_age_sec": float(raw.get("vcenter_snapshot_age_sec") or 0.0),
                    "host_perf_shed": bool(raw.get("host_perf_shed")),
                    "pool": self._pmapi_pool.stats() if self._pmapi_pool else {"active_contexts": 0, "max_contexts": 32},
                },
            }

    def get_culprits(
        self,
        scope: str = "fleet",
        *,
        target: Optional[str] = None,
        k: int = 25,
    ) -> Dict[str, Any]:
        parent_host = target if scope == "esx" else None
        cluster_id = target if scope == "cluster" else None
        items = self._culprit_store.latest(scope, k=k, parent_host=parent_host, cluster_id=cluster_id)
        with self._lock:
            ts = int((self._latest_raw or {}).get("bucket_ts") or time.time())
        return {
            "schema": "pmvmware.culprits.v1",
            "ts": ts,
            "scope": scope,
            "target": target or "all",
            "k": max(1, min(25, int(k))),
            "items": items,
        }

    def get_posture(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._latest_posture_flat)

    def drilldown_host(self, host: str) -> Dict[str, Any]:
        """On-demand per-VM drill-down; fails closed for Lockdown-Mode hosts without fabricating rows."""
        with self._lock:
            raw = self._latest_raw or {}
            match = next(
                (h for h in (raw.get("hosts") or []) if str(h.get("esxi_host")).lower() == host.lower()),
                None,
            )
            if match is not None and match.get("esxi_direct_available") is False:
                return {
                    "schema": "pmvmware.drilldown.v1",
                    "host": host,
                    "status": "unavailable_lockdown",
                    "message": "Unavailable (ESXi direct polling disabled)",
                    "culprits": [],
                }
        items = self._culprit_store.latest("esx", k=25, parent_host=host)
        return {
            "schema": "pmvmware.drilldown.v1",
            "host": host,
            "status": "ok",
            "message": None,
            "culprits": items,
        }
