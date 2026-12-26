"""Multi-scope telemetry hub coordinating pmesx, pmvmcluster, and pmvmfleet collectors."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from .archive_replay import ArchiveVmwareSource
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
        archive_source: Optional[ArchiveVmwareSource] = None,
        pmapi_pool: Optional[BoundedPmapiPool] = None,
        culprit_db: Optional[Path] = None,
        posture_out: Optional[Path] = None,
        lifecycle_catalog_path: Optional[Path] = None,
        kev_catalog_path: Optional[Path] = None,
        tick_seconds: int = 20,
    ) -> None:
        self._mock_source = mock_source
        self._archive_source = archive_source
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
        elif self._archive_source is not None:
            for _ in range(self._archive_source.seed_ticks):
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
        if self._latest_raw is None:
            try:
                self.poll_once()
            except Exception:
                pass
        while not self._stop_event.wait(timeout=self._tick_seconds):
            try:
                self.poll_once()
            except Exception:
                pass

    def poll_once(self) -> Optional[Dict[str, Any]]:
        if self._mock_source is not None:
            raw = self._mock_source.next_tick()
        elif self._archive_source is not None:
            raw = self._archive_source.next_tick()
        else:
            raw = self._poll_live_pmapi()
        if raw is None:
            return None
        self._ingest_raw(raw)
        return raw

    @staticmethod
    def _inst_map(val: Any) -> Dict[str, Any]:
        return val if isinstance(val, dict) else {}

    def _hydrate_vcenter_metrics(
        self,
        vc: Mapping[str, Any],
        target: str,
        tags: Mapping[str, str],
        raw: Dict[str, Any],
        seen_host_ids: set[str],
        seen_cluster_ids: set[str],
        seen_ds_ids: set[str],
    ) -> None:
        if vc.get("nextgen_vmware_vcenter.api.responding") is None:
            return
        im = self._inst_map
        vc_resp = int(vc["nextgen_vmware_vcenter.api.responding"] or 0)
        vc_lat = float(vc.get("nextgen_vmware_vcenter.poll.latency_sec") or 0.0)
        vc_age = float(vc.get("nextgen_vmware_vcenter.poll.snapshot_age_sec") or 0.0)
        vc_shed = bool(vc.get("nextgen_vmware_vcenter.poll.host_perf_shed"))
        vc_cert = vc.get("nextgen_vmware_vcenter.posture.cert_expiry_days")
        vc_alarms = int(vc.get("nextgen_vmware_vcenter.posture.active_alarms_red") or 0)

        first_vc = not bool(raw.get("_vcenter_hydrated"))
        raw["_vcenter_hydrated"] = True
        raw["vcenter_responding"] = vc_resp if first_vc else min(int(raw["vcenter_responding"]), vc_resp)
        raw["vcenter_poll_latency_sec"] = vc_lat if first_vc else max(float(raw["vcenter_poll_latency_sec"]), vc_lat)
        raw["vcenter_snapshot_age_sec"] = vc_age if first_vc else max(float(raw["vcenter_snapshot_age_sec"]), vc_age)
        raw["host_perf_shed"] = vc_shed if first_vc else (bool(raw["host_perf_shed"]) or vc_shed)
        if vc_cert is not None:
            prev_cert = raw.get("cert_expiry_days")
            raw["cert_expiry_days"] = int(vc_cert) if prev_cert is None else min(int(prev_cert), int(vc_cert))
        raw["active_alarms_red"] = vc_alarms if first_vc else (int(raw["active_alarms_red"]) + vc_alarms)

        h_cpu = im(vc.get("nextgen_vmware_vcenter.host.cpu.usage_percent"))
        h_ready = im(vc.get("nextgen_vmware_vcenter.host.cpu.ready_pct"))
        h_costop = im(vc.get("nextgen_vmware_vcenter.host.cpu.costop_pct"))
        h_mem = im(vc.get("nextgen_vmware_vcenter.host.mem.usage_percent"))
        h_conn = im(vc.get("nextgen_vmware_vcenter.host.connection_state"))
        h_maint = im(vc.get("nextgen_vmware_vcenter.host.maintenance_mode"))
        h_sku = im(vc.get("nextgen_vmware_vcenter.host.hardware.sku"))
        h_build = im(vc.get("nextgen_vmware_vcenter.host.build"))
        h_cl = im(vc.get("nextgen_vmware_vcenter.host.cluster"))
        h_fdm = im(vc.get("nextgen_vmware_vcenter.host.ha_fdm_state"))
        vc_id = tags.get("vcenter_id") or target

        # Per-host vSAN congestion max across mem/slab/ssd/log/comp
        vsan_cong_maps = [
            im(vc.get(f"nextgen_vmware_vcenter.vsan.host.congestion.{kind}"))
            for kind in ("mem", "slab", "ssd", "log", "comp")
        ]

        for h_inst in sorted(set(h_cpu.keys()) | set(h_conn.keys())):
            eid_key = f"{vc_id}::{h_inst}"
            if eid_key in seen_host_ids:
                continue
            seen_host_ids.add(eid_key)
            htags = self._pmapi_pool._allowlist.tags_for(h_inst) if self._pmapi_pool else {}
            cong_max = max((int(m.get(h_inst) or 0) for m in vsan_cong_maps), default=0)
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
                    "esxi_direct_available": self._pmapi_pool._allowlist.is_allowed(h_inst) if self._pmapi_pool else False,
                    "lockdown_mode": False,
                    "ssh_enabled": False,
                    "ha_fdm_state": int(h_fdm.get(h_inst) or 0),
                    "snapshot_age_sec": vc_age,
                    "poll_consecutive_failures": int(vc.get("nextgen_vmware_vcenter.poll.consecutive_failures") or 0),
                    "host_perf_shed": vc_shed,
                    "cpu_usage_pct": h_cpu.get(h_inst),
                    "cpu_ready_pct": h_ready.get(h_inst),
                    "cpu_costop_pct": h_costop.get(h_inst),
                    "mem_usage_pct": h_mem.get(h_inst),
                    "vsan_congestion_max": cong_max,
                    "storage_gavg_ms": None,
                    "storage_total_iops": None,
                }
            )

        cl_ha_en = im(vc.get("nextgen_vmware_vcenter.cluster.ha.enabled"))
        cl_def = im(vc.get("nextgen_vmware_vcenter.cluster.ha.failover_deficit"))
        cl_iso = im(vc.get("nextgen_vmware_vcenter.cluster.ha.isolated_hosts"))
        cl_hb = im(vc.get("nextgen_vmware_vcenter.cluster.ha.heartbeat_datastores"))
        cl_drs = im(vc.get("nextgen_vmware_vcenter.cluster.drs.score_pct"))
        cl_vmot = im(vc.get("nextgen_vmware_vcenter.cluster.drs.vmotion.active"))
        cl_vsan = im(vc.get("nextgen_vmware_vcenter.vsan.cluster.enabled"))
        cl_vsan_st = im(vc.get("nextgen_vmware_vcenter.vsan.cluster.health_status"))
        cl_resync_obj = im(vc.get("nextgen_vmware_vcenter.vsan.cluster.resync.objects"))
        cl_resync_eta = im(vc.get("nextgen_vmware_vcenter.vsan.cluster.resync.eta_sec"))
        for cid in sorted(set(cl_ha_en.keys()) | set(cl_def.keys())):
            if cid in seen_cluster_ids:
                continue
            seen_cluster_ids.add(cid)
            cl_cong = max((int(h.get("vsan_congestion_max") or 0) for h in raw["hosts"] if h.get("cluster_id") == cid), default=0)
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
                    "vsan_resync_objects": int(cl_resync_obj.get(cid) or 0),
                    "vsan_resync_eta_sec": int(cl_resync_eta.get(cid) or 0),
                    "vsan_congestion_max": cl_cong,
                }
            )

        ds_acc = im(vc.get("nextgen_vmware_vcenter.datastore.accessible"))
        ds_cap = im(vc.get("nextgen_vmware_vcenter.datastore.capacity_bytes"))
        ds_free = im(vc.get("nextgen_vmware_vcenter.datastore.free_bytes"))
        ds_cluster_map: Dict[str, str] = {}
        for h in raw["hosts"]:
            h_ds = str(h.get("datastore_id") or "")
            h_cl_id = str(h.get("cluster_id") or "")
            if h_ds and h_cl_id and h_ds not in ds_cluster_map:
                ds_cluster_map[h_ds] = h_cl_id
        for dsid in sorted(set(ds_acc.keys()) | set(ds_cap.keys())):
            if dsid in seen_ds_ids:
                continue
            seen_ds_ids.add(dsid)
            cap = int(ds_cap.get(dsid) or 0)
            free = int(ds_free.get(dsid) or 0)
            acc = int(ds_acc.get(dsid) if ds_acc.get(dsid) is not None else 1)
            raw["datastores"].append(
                {
                    "datastore_id": dsid,
                    "cluster_id": ds_cluster_map.get(dsid) or tags.get("cluster_id", "default"),
                    "type": "shared",
                    "accessible": acc,
                    "capacity_bytes": cap,
                    "free_bytes": free,
                    "free_pct": round(free / cap * 100.0, 2) if cap > 0 else 100.0,
                }
            )
            if acc == 0:
                for h in raw["hosts"]:
                    if str(h.get("datastore_id") or "") == dsid:
                        h["datastore_accessible"] = 0

    def _hydrate_nsx_metrics(
        self,
        nsx_m: Mapping[str, Any],
        raw: Dict[str, Any],
        seen_edge_ids: set[str],
    ) -> None:
        if nsx_m.get("nextgen_vmware_nsx.api.responding") is None:
            return
        im = self._inst_map
        raw["nsx"]["control_plane_status"] = str(
            nsx_m.get("nextgen_vmware_nsx.cluster.control_plane.status_label") or "UP"
        )
        raw["nsx"]["bfd_tunnels_up"] = int(nsx_m.get("nextgen_vmware_nsx.fabric.bfd.tunnels_up") or 0)
        raw["nsx"]["bfd_tunnels_down"] = int(nsx_m.get("nextgen_vmware_nsx.fabric.bfd.tunnels_down") or 0)
        bgp_est = im(nsx_m.get("nextgen_vmware_nsx.routing.bgp.neighbor.established"))
        raw["nsx"]["bgp_peers_down"] = sum(1 for v in bgp_est.values() if int(v or 0) == 0)

        tn_fqdn = im(nsx_m.get("nextgen_vmware_nsx.transport_node.host_fqdn"))
        tn_ccid = im(nsx_m.get("nextgen_vmware_nsx.transport_node.compute_collection_id"))
        tn_st = im(nsx_m.get("nextgen_vmware_nsx.transport_node.status_label"))
        for tn_id in sorted(set(tn_st.keys()) | set(tn_fqdn.keys())):
            raw["nsx"]["transport_nodes"][tn_id] = {
                "host_fqdn": str(tn_fqdn.get(tn_id) or ""),
                "compute_collection_id": str(tn_ccid.get(tn_id) or ""),
                "status_label": str(tn_st.get(tn_id) or "UP"),
            }

        edge_max = im(nsx_m.get("nextgen_vmware_nsx.edge.node.datapath.cpu_max_core_pct"))
        edge_avg = im(nsx_m.get("nextgen_vmware_nsx.edge.node.datapath.cpu_avg_core_pct"))
        edge_mem = im(nsx_m.get("nextgen_vmware_nsx.edge.node.mem_used_pct"))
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

    def _extract_esxi_entities(
        self,
        esx_m: Mapping[str, Any],
        target: str,
        tags: Mapping[str, str],
    ) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Parse per-VM, per-LUN, and per-NIC records from a 428 ESXi fetch."""
        im = self._inst_map
        cid = tags.get("cluster_id", "")

        vm_ready = im(esx_m.get("nextgen_vmware_esxi.vm.cpu.ready_pct"))
        vm_costop = im(esx_m.get("nextgen_vmware_esxi.vm.cpu.costop_pct"))
        vm_riops = im(esx_m.get("nextgen_vmware_esxi.vm.storage.read_iops"))
        vm_wiops = im(esx_m.get("nextgen_vmware_esxi.vm.storage.write_iops"))
        vm_rxdrop = im(esx_m.get("nextgen_vmware_esxi.vm.net.rx_dropped"))
        vm_txdrop = im(esx_m.get("nextgen_vmware_esxi.vm.net.tx_dropped"))
        vm_scnt = im(esx_m.get("nextgen_vmware_esxi.vm.snapshot.count"))
        vm_sage = im(esx_m.get("nextgen_vmware_esxi.vm.snapshot.oldest_age_seconds"))
        vm_ds = im(esx_m.get("nextgen_vmware_esxi.vm.datastore"))
        vms: List[Dict[str, Any]] = []
        all_vids = sorted(
            set().union(vm_ready, vm_costop, vm_riops, vm_wiops, vm_rxdrop, vm_txdrop, vm_scnt, vm_sage, vm_ds)
        )
        for vid in all_vids:
            vms.append(
                {
                    "vm_id": vid,
                    "vm_name": vid,
                    "esxi_host": target,
                    "cluster_id": cid,
                    "cpu_ready_pct": float(vm_ready.get(vid) or 0.0),
                    "cpu_costop_pct": float(vm_costop.get(vid) or 0.0),
                    "storage_read_iops": float(vm_riops.get(vid) or 0.0),
                    "storage_write_iops": float(vm_wiops.get(vid) or 0.0),
                    "net_rx_dropped": float(vm_rxdrop.get(vid) or 0.0),
                    "net_tx_dropped": float(vm_txdrop.get(vid) or 0.0),
                    "snapshot_count": int(vm_scnt.get(vid) or 0),
                    "snapshot_oldest_age_seconds": int(vm_sage.get(vid) or 0),
                    "datastore": str(vm_ds.get(vid) or ""),
                }
            )

        l_davg_r = im(esx_m.get("nextgen_vmware_esxi.storage.lun.davg_read_ms"))
        l_davg_w = im(esx_m.get("nextgen_vmware_esxi.storage.lun.davg_write_ms"))
        l_kavg_r = im(esx_m.get("nextgen_vmware_esxi.storage.lun.kavg_read_ms"))
        l_kavg_w = im(esx_m.get("nextgen_vmware_esxi.storage.lun.kavg_write_ms"))
        l_gavg_r = im(esx_m.get("nextgen_vmware_esxi.storage.lun.gavg_read_ms"))
        l_gavg_w = im(esx_m.get("nextgen_vmware_esxi.storage.lun.gavg_write_ms"))
        l_riops = im(esx_m.get("nextgen_vmware_esxi.storage.lun.read_iops"))
        l_wiops = im(esx_m.get("nextgen_vmware_esxi.storage.lun.write_iops"))
        l_qd = im(esx_m.get("nextgen_vmware_esxi.storage.lun.queue_depth"))
        l_pa = im(esx_m.get("nextgen_vmware_esxi.storage.lun.paths_active"))
        l_pd = im(esx_m.get("nextgen_vmware_esxi.storage.lun.paths_dead"))
        luns: List[Dict[str, Any]] = []
        all_lids = sorted(
            set().union(l_davg_r, l_davg_w, l_kavg_r, l_kavg_w, l_gavg_r, l_gavg_w, l_riops, l_wiops, l_qd, l_pa, l_pd)
        )
        for lid in all_lids:
            luns.append(
                {
                    "lun_id": lid,
                    "esxi_host": target,
                    "cluster_id": cid,
                    "davg_read_ms": float(l_davg_r.get(lid) or 0.0),
                    "davg_write_ms": float(l_davg_w.get(lid) or 0.0),
                    "kavg_read_ms": float(l_kavg_r.get(lid) or 0.0),
                    "kavg_write_ms": float(l_kavg_w.get(lid) or 0.0),
                    "gavg_read_ms": float(l_gavg_r.get(lid) or 0.0),
                    "gavg_write_ms": float(l_gavg_w.get(lid) or 0.0),
                    "read_iops": float(l_riops.get(lid) or 0.0),
                    "write_iops": float(l_wiops.get(lid) or 0.0),
                    "queue_depth": float(l_qd.get(lid) or 0.0),
                    "paths_active": int(l_pa.get(lid) if l_pa.get(lid) is not None else 1),
                    "paths_dead": int(l_pd.get(lid) or 0),
                }
            )

        n_up = im(esx_m.get("nextgen_vmware_esxi.net.nic.link_up"))
        n_spd = im(esx_m.get("nextgen_vmware_esxi.net.nic.link_speed_mbps"))
        n_drx = im(esx_m.get("nextgen_vmware_esxi.net.nic.dropped_rx"))
        n_dtx = im(esx_m.get("nextgen_vmware_esxi.net.nic.dropped_tx"))
        nics: List[Dict[str, Any]] = []
        for nid in sorted(set().union(n_up, n_spd, n_drx, n_dtx)):
            nics.append(
                {
                    "nic": nid,
                    "link_up": int(n_up.get(nid) if n_up.get(nid) is not None else 1),
                    "link_speed_mbps": int(n_spd.get(nid) or 0),
                    "dropped_rx": float(n_drx.get(nid) or 0.0),
                    "dropped_tx": float(n_dtx.get(nid) or 0.0),
                }
            )

        return vms, luns, nics

    def _hydrate_esxi_metrics(
        self,
        esx_m: Mapping[str, Any],
        target: str,
        tags: Mapping[str, str],
        raw: Dict[str, Any],
        seen_host_ids: set[str],
    ) -> None:
        if esx_m.get("nextgen_vmware_esxi.esxi.responding") is None:
            return
        im = self._inst_map
        vms, luns, nics = self._extract_esxi_entities(esx_m, target, tags)
        raw["vms"].extend(vms)
        raw["luns"].extend(luns)

        # Roll up worst LUN/NIC/memory/pCPU/NUMA signals onto the matching or standalone host record
        pcpu_map = im(esx_m.get("nextgen_vmware_esxi.host.pcpu.utilization_pct"))
        numa_map = im(esx_m.get("nextgen_vmware_esxi.host.numa.local_mem_percent"))
        mem_cap = float(esx_m.get("nextgen_vmware_esxi.host.memory.capacity_bytes") or 0.0)
        mem_bal = float(esx_m.get("nextgen_vmware_esxi.host.memory.ballooned_bytes") or 0.0)
        balloon_pct = round(mem_bal / mem_cap * 100.0, 2) if mem_cap > 0 else 0.0

        active_luns = [l for l in luns if (l["read_iops"] + l["write_iops"]) >= 10.0]
        apd_luns = [l for l in luns if l["paths_active"] == 0 and l["paths_dead"] > 0]
        worst_gavg = max(
            (max(l["gavg_read_ms"], l["gavg_write_ms"]) for l in active_luns),
            default=None,
        )
        if apd_luns:
            apd_gavg = max(
                (max(l["gavg_read_ms"], l["gavg_write_ms"]) for l in apd_luns),
                default=100.0,
            )
            worst_gavg = max(worst_gavg or 0.0, apd_gavg if apd_gavg > 0.0 else 100.0)
        ds_avail_map = im(esx_m.get("nextgen_vmware_esxi.storage.datastore.availability_state"))
        ds_inaccessible = any(int(v or 0) >= 1 for v in ds_avail_map.values())
        total_iops = sum(l["read_iops"] + l["write_iops"] for l in luns) if luns else None
        net_drops = sum(n["dropped_rx"] + n["dropped_tx"] for n in nics)
        uplink_down = any(n["link_up"] == 0 for n in nics)

        is_responding = bool(esx_m.get("nextgen_vmware_esxi.esxi.responding"))
        host_patch: Dict[str, Any] = {
            "responding": 1 if is_responding else 0,
            "esxi_responding": 1 if is_responding else 0,
            "esxi_direct_available": is_responding,
            "snapshot_age_sec": float(esx_m.get("nextgen_vmware_esxi.refresh.age") or 0.0),
            "poll_consecutive_failures": int(esx_m.get("nextgen_vmware_esxi.poll.consecutive_failures") or 0),
            "cpu_usage_pct": esx_m.get("nextgen_vmware_esxi.host.cpu.utilization_pct"),
            "cpu_ready_pct": esx_m.get("nextgen_vmware_esxi.host.cpu.ready_pct"),
            "mem_balloon_pct": balloon_pct,
            "host_memory_state": esx_m.get("nextgen_vmware_esxi.host.memory.state"),
            "storage_gavg_ms": worst_gavg,
            "storage_total_iops": total_iops,
            "paths_active": 0 if apd_luns else (min((l["paths_active"] for l in luns), default=1)),
            "paths_dead": max((l["paths_dead"] for l in luns), default=0),
            "datastore_accessible": 0 if (ds_inaccessible or apd_luns) else 1,
            "active_uplink_down": uplink_down,
            "net_drops_per_sec": net_drops,
            "pcpu_utilization": [float(v) for _, v in sorted(pcpu_map.items())],
            "numa_local_mem_pct": [float(v) for _, v in sorted(numa_map.items())],
            "nics": nics,
            "ssh_enabled": bool(esx_m.get("nextgen_vmware_esxi.posture.ssh_enabled")),
            "lockdown_mode": bool(esx_m.get("nextgen_vmware_esxi.posture.lockdown_mode")),
        }

        existing = next(
            (h for h in raw["hosts"] if str(h.get("esxi_host")).lower() == target.lower()),
            None,
        )
        if existing is not None:
            existing.update({k: v for k, v in host_patch.items() if v is not None})
        else:
            eid_key = f"direct::{target}"
            if eid_key not in seen_host_ids:
                seen_host_ids.add(eid_key)
                standalone = {
                    "entity_id": eid_key,
                    "esxi_host": target,
                    "cluster_id": tags.get("cluster_id", "standalone"),
                    "vcenter_id": tags.get("vcenter_id", "direct"),
                    "datastore_id": tags.get("datastore_id", ""),
                    "nsx_tn_id": tags.get("nsx_tn_id", ""),
                    "nsx_edge": tags.get("nsx_edge", ""),
                    "uplink": tags.get("uplink", ""),
                    "hardware_sku": tags.get("hardware_sku", "unknown"),
                    "esxi_build": tags.get("esxi_build", ""),
                    "site": tags.get("site", ""),
                    "connection_state": "connected" if is_responding else "notResponding",
                    "maintenance_mode": False,
                }
                standalone.update(host_patch)
                raw["hosts"].append(standalone)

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

        seen_host_ids: set[str] = set()
        seen_cluster_ids: set[str] = set()
        seen_ds_ids: set[str] = set()
        seen_edge_ids: set[str] = set()

        _role_order = {"vcenter": 0, "vcsa": 0, "nsx": 1, "": 2, "esxi": 3}
        ordered_targets = sorted(
            targets,
            key=lambda t: (_role_order.get((self._pmapi_pool._allowlist.tags_for(t).get("role") or "").lower(), 9), t),
        )

        for target in ordered_targets:
            tags = self._pmapi_pool._allowlist.tags_for(target)
            role = (tags.get("role") or "").lower()
            if role not in ("", "vcenter", "vcsa", "nsx", "esxi"):
                continue
            try:
                client = self._pmapi_pool.acquire(target)
            except (PermissionError, ValueError):
                continue

            if role in ("", "vcenter", "vcsa"):
                self._hydrate_vcenter_metrics(
                    client.fetch_metrics(VCENTER_METRICS),
                    target,
                    tags,
                    raw,
                    seen_host_ids,
                    seen_cluster_ids,
                    seen_ds_ids,
                )
            if role in ("", "nsx", "vcenter"):
                self._hydrate_nsx_metrics(client.fetch_metrics(NSX_METRICS), raw, seen_edge_ids)
            if role in ("", "esxi"):
                self._hydrate_esxi_metrics(
                    client.fetch_metrics(ESXI_METRICS),
                    target,
                    tags,
                    raw,
                    seen_host_ids,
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

    @staticmethod
    def _headroom_summary(
        datastores: List[Dict[str, Any]],
        vms: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Compute hard-limit headroom summary (datastore free % and stale snapshot age)."""
        free_vals = [float(d["free_pct"]) for d in datastores if d.get("free_pct") is not None]
        min_free = round(min(free_vals), 1) if free_vals else None
        inacc = sum(1 for d in datastores if int(d.get("accessible", 1)) == 0)
        max_snap_sec = max((int(v.get("snapshot_oldest_age_seconds") or 0) for v in vms), default=0)
        max_snap_hr = round(max_snap_sec / 3600.0, 1)
        warnings: List[str] = []
        if inacc > 0:
            warnings.append(f"{inacc} datastore(s) inaccessible (APD/PDL)")
        if min_free is not None and min_free < 20.0:
            warnings.append(f"min datastore free space {min_free}% (<20% threshold)")
        if max_snap_hr >= 72.0:
            warnings.append(f"stale VM snapshot age {max_snap_hr}h (>=72h threshold)")
        return {
            "all_clear": len(warnings) == 0,
            "min_datastore_free_pct": min_free,
            "inaccessible_datastores": inacc,
            "max_snapshot_age_hours": max_snap_hr,
            "warnings": warnings,
        }

    @staticmethod
    def _context_summary(
        host_rows: List[Dict[str, Any]],
        clusters: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Elastic consumption summary for the collapsed Context row (non-alerting)."""
        cpu_vals = [float(h["cpu_usage_pct"]) for h in host_rows if h.get("cpu_usage_pct") is not None]
        mem_vals = [float(h["mem_usage_pct"]) for h in host_rows if h.get("mem_usage_pct") is not None]
        return {
            "note": "Elastic consumption context only — never triggers Lens 1 impact verdicts on its own.",
            "host_cpu_usage_max_pct": round(max(cpu_vals), 1) if cpu_vals else None,
            "host_mem_usage_max_pct": round(max(mem_vals), 1) if mem_vals else None,
            "active_vmotions": sum(int(c.get("drs_active_vmotions") or 0) for c in clusters),
            "host_count": len(host_rows),
        }

    @staticmethod
    def _cause_hypothesis(
        breach_reasons: List[str],
        attribution: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Phrase cause class as an evidence-backed hypothesis (Guide Finding 1.6)."""
        joined = " ".join(breach_reasons).lower()
        if not breach_reasons:
            return {"cause_class": "none", "confidence": "n/a", "statement": "No active impact hypothesis."}
        if any(tok in joined for tok in ("all_paths_down", "inaccessible", "isolated", "dpdk", "bfd", "bgp", "uplink", "control_plane", "vsan_congestion")):
            return {
                "cause_class": "transient_fault",
                "confidence": "medium-high",
                "statement": "Hypothesis: likely transient fault or shared infrastructure failure (verify storage fabric / NSX Edge / vSAN evidence below).",
            }
        if any(tok in joined for tok in ("cpu_ready", "cpu_costop", "mem_balloon", "mem_swapin", "host_memory_state")):
            if attribution and attribution.get("classification") == "CORRELATED_COHORT_INCIDENT":
                return {
                    "cause_class": "insufficient_resource",
                    "confidence": "medium",
                    "statement": "Hypothesis: likely insufficient host/cluster resource across a shared cohort (check Top-K VMs and cohort factors).",
                }
            return {
                "cause_class": "unsupportable_workload",
                "confidence": "medium",
                "statement": "Hypothesis: likely unsupportable workload or noisy-neighbor VM contention (check Top-K VMs by CPU Ready / Co-Stop / Swap-in).",
            }
        return {
            "cause_class": "insufficient_resource",
            "confidence": "low",
            "statement": "Hypothesis: resource contention under investigation (inspect subsystem rows and Top-K culprits).",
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
            host_vms = [v for v in (raw.get("vms") or []) if v.get("esxi_host") == fqdn]
            host_ds = [d for d in (raw.get("datastores") or []) if d.get("datastore_id") == (selected or {}).get("datastore_id")]
            slo_keys = ("verdict", "good_minutes", "bad_minutes", "unknown_minutes", "yield_pct", "coverage_pct", "unknown_pct", "low_confidence", "latest_breach_reasons")
            return {
                "schema": "pmvmware.esx.v1",
                "ts": int(raw.get("bucket_ts") or time.time()),
                "host": fqdn,
                "cluster_id": (selected or {}).get("cluster_id"),
                "site": (selected or {}).get("site"),
                "window": window,
                "slo": {k: slo_summary[k] for k in slo_keys},
                "cause_hypothesis": self._cause_hypothesis(slo_summary.get("latest_breach_reasons") or []),
                "proxy_psi": {
                    res: {"value": psi_vals[res], "source": "MODELLED"}
                    for res in ("cpu", "mem", "storage", "net")
                },
                "series": slo_summary["series"],
                "pcpu_skew": list((selected or {}).get("pcpu_utilization") or []),
                "numa_local_pct": list((selected or {}).get("numa_local_mem_pct") or []),
                "nics": list((selected or {}).get("nics") or []),
                "luns": luns,
                "headroom": self._headroom_summary(host_ds, host_vms),
                "context": self._context_summary([selected] if selected else [], []),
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
            cl_vms = [v for v in (raw.get("vms") or []) if v.get("cluster_id") == cid]
            slo_keys = ("verdict", "good_minutes", "bad_minutes", "unknown_minutes", "yield_pct", "coverage_pct", "unknown_pct", "low_confidence", "latest_breach_reasons")
            return {
                "schema": "pmvmware.cluster.v1",
                "ts": int(raw.get("bucket_ts") or time.time()),
                "cluster_id": cid,
                "window": window,
                "slo": {k: slo_summary[k] for k in slo_keys},
                "cause_hypothesis": self._cause_hypothesis(slo_summary.get("latest_breach_reasons") or [], attr),
                "series": slo_summary["series"],
                "dark_hosts": dark.to_dict(),
                "headroom": self._headroom_summary(cl_ds, cl_vms),
                "context": self._context_summary(cl_hosts, [cl] if cl else []),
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
            slo_keys = ("verdict", "good_minutes", "bad_minutes", "unknown_minutes", "yield_pct", "coverage_pct", "unknown_pct", "low_confidence", "latest_breach_reasons")
            return {
                "schema": "pmfleet.summary.v1",
                "ts": int(raw.get("bucket_ts") or time.time()),
                "window": window,
                "fleet_slo": {k: slo_summary[k] for k in slo_keys},
                "cause_hypothesis": self._cause_hypothesis(slo_summary.get("latest_breach_reasons") or [], attr),
                "series": slo_summary["series"],
                "dark_hosts": dark.to_dict(),
                "headroom": self._headroom_summary(list(raw.get("datastores") or []), list(raw.get("vms") or [])),
                "context": self._context_summary(filtered_hosts, list(raw.get("clusters") or [])),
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
        """On-demand per-VM/LUN drill-down; fails closed for Lockdown-Mode hosts without fabricating rows."""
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

        # Live PMAPI on-demand 428 fetch when running without mock or archive replay
        if self._mock_source is None and self._archive_source is None and self._pmapi_pool is not None:
            if not self._pmapi_pool._allowlist.is_allowed(host):
                return {
                    "schema": "pmvmware.drilldown.v1",
                    "host": host,
                    "status": "unavailable_lockdown",
                    "message": "Unavailable (ESXi direct polling disabled)",
                    "culprits": [],
                }
            try:
                client = self._pmapi_pool.acquire(host)
            except (PermissionError, ValueError):
                return {
                    "schema": "pmvmware.drilldown.v1",
                    "host": host,
                    "status": "unavailable_lockdown",
                    "message": "Unavailable (ESXi direct polling disabled)",
                    "culprits": [],
                }
            esx_m = client.fetch_metrics(ESXI_METRICS)
            if not esx_m.get("nextgen_vmware_esxi.esxi.responding"):
                return {
                    "schema": "pmvmware.drilldown.v1",
                    "host": host,
                    "status": "error",
                    "message": "ESXi host unreachable or direct polling disabled",
                    "culprits": [],
                }
            tags = self._pmapi_pool._allowlist.tags_for(host)
            vms, luns, _ = self._extract_esxi_entities(esx_m, host, tags)
            culprits = rank_top_k_culprits({"vms": vms, "luns": luns}, k=25)
            return {
                "schema": "pmvmware.drilldown.v1",
                "host": host,
                "status": "ok",
                "message": None,
                "culprits": culprits,
            }

        items = self._culprit_store.latest("esx", k=25, parent_host=host)
        return {
            "schema": "pmvmware.drilldown.v1",
            "host": host,
            "status": "ok",
            "message": None,
            "culprits": items,
        }
