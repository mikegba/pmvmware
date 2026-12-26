"""End-to-end tests for EnterpriseEstateSimulator, MockPmproxyServer, live PMAPI hydration, and archives."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Tuple

from pmvmware_core.archive_replay import ArchiveVmwareSource
from pmvmware_core.collectors import VmwareTelemetryHub
from pmvmware_core.mock_pmproxy import MockPmproxyServer
from pmvmware_core.pmapi_pool import BoundedPmapiPool, VmwareTargetAllowlist
from pmvmware_core.sim_estate import ENTERPRISE_SCENARIOS, FAULT_TYPES, EnterpriseEstateSimulator

_REPO_ROOT = Path(__file__).resolve().parent.parent
_FIXTURES_DIR = _REPO_ROOT / "fixtures"
_ARCHIVES_DIR = _FIXTURES_DIR / "archives"
_SIM_INVENTORY = _FIXTURES_DIR / "sim_inventory.json"


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: Any = None,
    headers: Dict[str, str] | None = None,
) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Accept": "application/json"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8")
            return exc.code, json.loads(raw)
        finally:
            exc.close()


class TestEnterpriseEstateSimulator(unittest.TestCase):
    def test_topology_counts_and_posture_diversity(self) -> None:
        sim = EnterpriseEstateSimulator(scenario="nominal", seed=2026)
        st = sim.status()
        self.assertEqual(st["counts"]["vcenters"], 2)
        self.assertEqual(st["counts"]["clusters"], 5)
        self.assertEqual(st["counts"]["hosts"], 40)
        self.assertEqual(st["counts"]["vms"], 200)
        self.assertEqual(st["counts"]["luns"], 80)
        self.assertEqual(st["counts"]["edges"], 5)

        snap = sim.current_snapshot()
        builds = {h["esxi_build"] for h in snap["hosts"]}
        self.assertIn("24280767", builds)
        self.assertIn("23305546", builds)
        self.assertIn("21424296", builds)
        self.assertTrue(any(h["ssh_enabled"] for h in snap["hosts"]))
        self.assertTrue(any(h["maintenance_mode"] for h in snap["hosts"]))
        self.assertEqual(sum(1 for h in snap["hosts"] if not h["esxi_direct_available"]), 2)

    def test_fault_injection_ttl_and_clear(self) -> None:
        sim = EnterpriseEstateSimulator(scenario="nominal", seed=2026)
        sim.inject_fault("mem_balloon_storm", target="esxi-m2-09.prod.local", duration_ticks=2)
        snap1 = sim.current_snapshot()
        h1 = next(h for h in snap1["hosts"] if h["esxi_host"] == "esxi-m2-09.prod.local")
        self.assertEqual(h1["host_memory_state"], 2)
        self.assertGreater(h1["mem_balloon_pct"], 20.0)

        # Advance past TTL -> fault expires automatically
        sim.next_tick(steps=2)
        snap2 = sim.current_snapshot()
        h2 = next(h for h in snap2["hosts"] if h["esxi_host"] == "esxi-m2-09.prod.local")
        self.assertEqual(h2["host_memory_state"], 0)

        # All declared scenarios and fault types are selectable
        for sc in ENTERPRISE_SCENARIOS:
            sim.set_scenario(sc)
        for ft in FAULT_TYPES:
            sim.inject_fault(ft)
        sim.clear_fault("all")
        self.assertEqual(sim.status()["active_faults"], [])


class TestMockPmproxyLiveIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.sim_srv = MockPmproxyServer(bind="127.0.0.1", port=0, scenario="nominal", manual_tick=True)
        self.base_url = f"http://127.0.0.1:{self.sim_srv.port}"
        self.thread = threading.Thread(target=self.sim_srv.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.sim_srv.stop()
        self.thread.join(timeout=2.0)

    def test_live_pmapi_hydration_fault_injection_and_drilldown(self) -> None:
        allowlist = VmwareTargetAllowlist.from_inventory_file(_SIM_INVENTORY)
        pool = BoundedPmapiPool(allowlist, pmproxy_url=self.base_url)
        hub = VmwareTelemetryHub(pmapi_pool=pool)
        try:
            hub.poll_once()
            # Cluster IDs must be allowlisted for ?cluster= queries, and background poll must NOT burn pool contexts on esxi_ondemand/cluster entries
            self.assertTrue(allowlist.is_allowed("cl-m2-core-01"))
            self.assertLessEqual(pool.stats()["active_contexts"], 10)
            fleet = hub.get_fleet_summary()
            self.assertEqual(len(fleet["clusters"]), 5)
            self.assertEqual(sum(fleet["dark_hosts"].values()), 40)
            self.assertEqual(fleet["dark_hosts"]["maintenance"], 1)
            self.assertEqual(fleet["dark_hosts"]["lockdown_limited"], 2)
            self.assertEqual(len(fleet["nsx"]["edges"]), 5)

            # On-demand 428 drilldown succeeds over HTTP for allowlisted esxi_ondemand host
            dd_ok = hub.drilldown_host("esxi-m2-02.prod.local")
            self.assertEqual(dd_ok["status"], "ok")
            self.assertGreater(len(dd_ok["culprits"]), 0)

            # Lockdown-only host fails closed without fabricating culprits
            dd_lock = hub.drilldown_host("esxi-edc-07.prod.local")
            self.assertEqual(dd_lock["status"], "unavailable_lockdown")
            self.assertEqual(dd_lock["culprits"], [])

            # Inject live vSAN congestion + NSX DPDK pin via HTTP control API
            st1, body1 = _http_json(
                f"{self.base_url}/sim/fault",
                method="POST",
                body={"fault": "vsan_congestion", "target": "cl-edc-vsan-01", "sku": "PowerEdge R760"},
            )
            self.assertEqual(st1, 200)
            self.assertEqual(len(body1["active_faults"]), 1)

            st2, _ = _http_json(
                f"{self.base_url}/sim/fault",
                method="POST",
                body={"fault": "nsx_dpdk_pin", "target": "edge-m2-01"},
            )
            self.assertEqual(st2, 200)

            hub.poll_once()
            cl = hub.get_cluster_snapshot(cluster_id="cl-edc-vsan-01")
            self.assertEqual(cl["vsan"]["health_status"], "red")
            self.assertEqual(cl["attribution"]["classification"], "CORRELATED_COHORT_INCIDENT")
            top_attrs = [f["attribute"] for f in cl["attribution"]["top_factors"]]
            self.assertTrue(any("PowerEdge R760" in a for a in top_attrs))

            fleet_fault = hub.get_fleet_summary()
            edge0 = next(e for e in fleet_fault["nsx"]["edges"] if e["edge_id"] == "edge-m2-01")
            self.assertAlmostEqual(edge0["cpu_max_core_pct"], 99.2, places=1)
            self.assertGreaterEqual(fleet_fault["nsx"]["bgp_peers_down"], 1)

            # Clear all faults and verify recovery
            st3, body3 = _http_json(f"{self.base_url}/sim/fault/clear", method="POST", body={})
            self.assertEqual(st3, 200)
            self.assertEqual(body3["active_faults"], [])

            hub.poll_once()
            cl_rec = hub.get_cluster_snapshot(cluster_id="cl-edc-vsan-01")
            self.assertEqual(cl_rec["vsan"]["health_status"], "green")

            # Verify datastore cluster_id mapping (not orphaned to "default")
            cl_m2 = hub.get_cluster_snapshot(cluster_id="cl-m2-core-01")
            self.assertTrue(any(d["datastore_id"] == "ds-m2-pure-nvme-01" for d in cl_m2["datastores"]))

            # Multi-vCenter host_perf_shed must NOT be overwritten by healthy vc-prod-02
            _http_json(f"{self.base_url}/sim/fault", method="POST", body={"fault": "lockdown_and_shed"})
            _http_json(f"{self.base_url}/sim/tick", method="POST", body={"steps": 1})
            hub.poll_once()
            fleet_shed = hub.get_fleet_summary()
            self.assertTrue(fleet_shed["watchdog"]["host_perf_shed"])

            # APD cascade over live PMAPI marks cluster impaired and datastore inaccessible
            _http_json(f"{self.base_url}/sim/fault/clear", method="POST", body={})
            _http_json(f"{self.base_url}/sim/fault", method="POST", body={"fault": "apd_cascade"})
            hub.poll_once()
            cl_apd = hub.get_cluster_snapshot(cluster_id="cl-m2-core-01")
            self.assertEqual(cl_apd["datastores"][0]["accessible"], 0)
            self.assertIn(cl_apd["slo"]["verdict"], ("IMPAIRED", "FAILING"))
        finally:
            hub.stop()

    def test_security_and_error_guards(self) -> None:
        code, _ = _http_json(f"{self.base_url}/sim/status", headers={"Host": "evil.example.com"})
        self.assertEqual(code, 403)

        code_bad_hs, _ = _http_json(f"{self.base_url}/pmapi/context?hostspec=bad/host")
        self.assertEqual(code_bad_hs, 400)

        code_unknown_hs, _ = _http_json(f"{self.base_url}/pmapi/context?hostspec=unknown-host.example.com")
        self.assertEqual(code_unknown_hs, 404)

        code_bad_ctx, _ = _http_json(f"{self.base_url}/pmapi/fetch?context=999999&names=a")
        self.assertEqual(code_bad_ctx, 404)

        code_bad_fault, _ = _http_json(
            f"{self.base_url}/sim/fault",
            method="POST",
            body={"fault": "not_a_real_fault"},
        )
        self.assertEqual(code_bad_fault, 400)


class TestShippedFixturesReplay(unittest.TestCase):
    def test_shipped_archives_load_and_replay(self) -> None:
        for fname in ("enterprise_apd_cascade.jsonl", "enterprise_multi_fault.jsonl"):
            path = _ARCHIVES_DIR / fname
            self.assertTrue(path.exists(), f"Missing shipped archive {path}")
            src = ArchiveVmwareSource(path, _ARCHIVES_DIR)
            self.assertEqual(src.tick_count, 30)
            hub = VmwareTelemetryHub(archive_source=src)
            try:
                # Advance into the fault phase (tick 6)
                for _ in range(3):
                    hub.poll_once()
                fleet = hub.get_fleet_summary()
                self.assertEqual(sum(fleet["dark_hosts"].values()), 40)
                self.assertIn(fleet["fleet_slo"]["verdict"], ("DEGRADED", "IMPAIRED", "FAILING"))
            finally:
                hub.stop()


if __name__ == "__main__":
    unittest.main()
