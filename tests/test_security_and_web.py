"""Unit tests for HTTP security boundaries, allowlist SSRF, Wallboard RBAC, and OpenMetrics."""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from pmvmware_core.collectors import VmwareTelemetryHub
from pmvmware_core.mock_scenarios import MockVmwareSource
from pmvmware_core.pmapi_pool import BoundedPmapiPool, VmwareTargetAllowlist
from pmvmware_core.web_server import build_server


class TestSecurityAndWeb(unittest.TestCase):
    def setUp(self) -> None:
        self.allowlist = VmwareTargetAllowlist(["esxi-*.prod.local", "cl-*"])
        self.hub = VmwareTelemetryHub(
            mock_source=MockVmwareSource("noisy_neighbor_cpu"),
            pmapi_pool=BoundedPmapiPool(self.allowlist),
        )
        self.server = build_server(
            bind="127.0.0.1",
            port=0,
            hub=self.hub,
            allowlist=self.allowlist,
            default_scope="fleet",
            wallboard=False,
            rbac_token="secret-rbac-token",
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.hub.stop()

    def _get(self, path: str, *, host_hdr: str | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3.0)
        hdrs = dict(headers or {})
        if host_hdr is not None:
            hdrs["Host"] = host_hdr
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        res_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, res_headers, body

    def test_dns_rebinding_host_header_rejected_403(self) -> None:
        status, _, body = self._get("/api/fleet/summary", host_hdr="evil.attacker.example")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "forbidden_host_header")

    def test_ssrf_unlisted_host_rejected_403(self) -> None:
        status, _, body = self._get("/api/vmware/drilldown?host=169.254.169.254")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "target_not_allowlisted")

    def test_bare_wildcard_allowlist_refused(self) -> None:
        with self.assertRaises(ValueError):
            VmwareTargetAllowlist(["*"])

    def test_inventory_manifest_file_loading(self) -> None:
        manifest = {
            "schema": "pmfleet.inventory.v1",
            "targets": [
                {
                    "pmcd_host": "vc-prod-01.corp.local:44321",
                    "role": "vcenter",
                    "tags": {"site": "M2"},
                    "children": [{"pmcd_host": "esxi-01.corp.local:44321", "role": "esxi"}],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "inv.json"
            p.write_text(json.dumps(manifest), encoding="utf-8")
            al = VmwareTargetAllowlist.from_inventory_file(p)
            self.assertTrue(al.is_allowed("esxi-01.corp.local:44321"))
            self.assertFalse(al.is_allowed("esxi-99.corp.local:44321"))
            self.assertEqual(al.tags_for("esxi-01.corp.local")["site"], "M2")

    def test_wallboard_redaction_and_csp_headers(self) -> None:
        status, hdrs, body = self._get("/api/esx/snapshot?host=esxi-m2-04.prod.local&mode=wallboard")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", hdrs["content-security-policy"])
        self.assertIn("object-src 'none'", hdrs["content-security-policy"])
        parsed = json.loads(body)
        self.assertEqual(parsed["host"], "[REDACTED]")

        # Verify NSX edge_id and attribution summaries also redact sensitive identifiers
        status2, _, body2 = self._get("/api/fleet/summary?mode=wallboard")
        self.assertEqual(status2, 200)
        text2 = body2.decode("utf-8")
        self.assertNotIn("edge-m2-01", text2)
        self.assertNotIn("esxi-m2-04.prod.local", text2)

    def test_live_pmapi_hydration_via_pool(self) -> None:
        class _FakeClient:
            def fetch_metrics(self, names):
                data = {n: None for n in names}
                if "nextgen_vmware_vcenter.api.responding" in data:
                    data["nextgen_vmware_vcenter.api.responding"] = 1
                    data["nextgen_vmware_vcenter.poll.snapshot_age_sec"] = 8.0
                    data["nextgen_vmware_vcenter.poll.latency_sec"] = 0.6
                    data["nextgen_vmware_vcenter.host.cpu.usage_percent"] = {"esxi-live-01": 42.0, "esxi-locked-02": 31.0}
                    data["nextgen_vmware_vcenter.host.cpu.ready_pct"] = {"esxi-live-01": 1.2, "esxi-locked-02": 0.9}
                    data["nextgen_vmware_vcenter.host.connection_state"] = {"esxi-live-01": "connected", "esxi-locked-02": "connected"}
                    data["nextgen_vmware_vcenter.host.cluster"] = {"esxi-live-01": "cl-live-01", "esxi-locked-02": "cl-live-01"}
                    data["nextgen_vmware_vcenter.cluster.ha.enabled"] = {"cl-live-01": 1}
                    data["nextgen_vmware_vcenter.cluster.ha.failover_deficit"] = {"cl-live-01": 0}
                if "nextgen_vmware_nsx.api.responding" in data:
                    data["nextgen_vmware_nsx.api.responding"] = 1
                    data["nextgen_vmware_nsx.cluster.control_plane.status_label"] = "UP"
                    data["nextgen_vmware_nsx.transport_node.host_fqdn"] = {"tn-1": "esxi-live-01"}
                    data["nextgen_vmware_nsx.edge.node.datapath.cpu_max_core_pct"] = {"edge-live-01": 19.5}
                return data

            def close(self):
                pass

        al = VmwareTargetAllowlist(
            ["vc-live-01:44321", "esxi-live-01"],
            target_tags={"vc-live-01:44321": {"role": "vcenter"}, "esxi-live-01": {"role": "esxi"}},
        )
        pool = BoundedPmapiPool(al, client_factory=lambda _hs: _FakeClient())  # type: ignore[arg-type]
        hub = VmwareTelemetryHub(mock_source=None, pmapi_pool=pool)
        try:
            hub.poll_once()
            fleet = hub.get_fleet_summary()
            self.assertEqual(fleet["dark_hosts"]["reporting"], 1)
            self.assertEqual(fleet["dark_hosts"]["lockdown_limited"], 1)
            self.assertEqual(fleet["nsx"]["joined_transport_nodes"], 1)
            self.assertEqual(fleet["nsx"]["edges"][0]["edge_id"], "edge-live-01")
        finally:
            hub.stop()

    def test_live_standalone_esxi_and_ondemand_drilldown(self) -> None:
        class _EsxiClient:
            def __init__(self, hostspec: str) -> None:
                self.hostspec = hostspec

            def fetch_metrics(self, names):
                data = {n: None for n in names}
                if self.hostspec in ("esxi-locked.prod.local", "esxi-cold-down.prod.local"):
                    data["nextgen_vmware_esxi.esxi.responding"] = 0
                    return data
                data["nextgen_vmware_esxi.esxi.responding"] = 1
                data["nextgen_vmware_esxi.refresh.age"] = 5.0
                data["nextgen_vmware_esxi.host.cpu.utilization_pct"] = 62.0
                data["nextgen_vmware_esxi.host.cpu.ready_pct"] = 14.5
                data["nextgen_vmware_esxi.host.pcpu.utilization_pct"] = {"0": 80.0, "1": 44.0}
                data["nextgen_vmware_esxi.host.numa.local_mem_percent"] = {"node0": 98.0}
                data["nextgen_vmware_esxi.vm.cpu.ready_pct"] = {"vm-hot": 14.5}
                data["nextgen_vmware_esxi.vm.cpu.costop_pct"] = {"vm-hot": 3.5}
                data["nextgen_vmware_esxi.storage.lun.gavg_read_ms"] = {"naa.6001": 6.0}
                data["nextgen_vmware_esxi.storage.lun.read_iops"] = {"naa.6001": 120.0}
                data["nextgen_vmware_esxi.storage.lun.paths_active"] = {"naa.6001": 4}
                data["nextgen_vmware_esxi.net.nic.link_up"] = {"vmnic0": 1}
                data["nextgen_vmware_esxi.net.nic.link_speed_mbps"] = {"vmnic0": 25000}
                return data

            def close(self):
                pass

        al = VmwareTargetAllowlist(
            ["esxi-ok.prod.local", "esxi-locked.prod.local", "esxi-cold-down.prod.local"],
            target_tags={
                "esxi-ok.prod.local": {"role": "esxi"},
                "esxi-locked.prod.local": {"role": "esxi"},
                "esxi-cold-down.prod.local": {"role": "vcenter"},
            },
        )
        pool = BoundedPmapiPool(al, client_factory=lambda hs: _EsxiClient(hs))  # type: ignore[arg-type]
        hub = VmwareTelemetryHub(mock_source=None, pmapi_pool=pool)
        try:
            hub.poll_once()
            esx = hub.get_esx_snapshot(host="esxi-ok.prod.local")
            self.assertEqual(esx["slo"]["verdict"], "IMPAIRED")
            self.assertEqual(esx["pcpu_skew"], [80.0, 44.0])
            self.assertEqual(esx["luns"][0]["lun_id"], "naa.6001")

            dd_ok = hub.drilldown_host("esxi-ok.prod.local")
            self.assertEqual(dd_ok["status"], "ok")
            self.assertEqual(dd_ok["culprits"][0]["entity_id"], "vm-hot")

            dd_lock = hub.drilldown_host("esxi-locked.prod.local")
            self.assertEqual(dd_lock["status"], "unavailable_lockdown")
            self.assertEqual(dd_lock["culprits"], [])

            # Non-responding standalone host must classify as not_responding (never reporting)
            fleet = hub.get_fleet_summary()
            self.assertEqual(fleet["dark_hosts"]["reporting"], 1)
            self.assertEqual(fleet["dark_hosts"]["not_responding"], 1)

            # Unlisted host fails closed inside drilldown_host even without HTTP layer
            dd_unlisted = hub.drilldown_host("169.254.169.254")
            self.assertEqual(dd_unlisted["status"], "unavailable_lockdown")

            # Cold allowlisted host whose on-demand 428 fetch reports responding=0 returns status="error"
            dd_cold_err = hub.drilldown_host("esxi-cold-down.prod.local")
            self.assertEqual(dd_cold_err["status"], "error")
            self.assertEqual(dd_cold_err["culprits"], [])
        finally:
            hub.stop()

    def test_plane_a_openmetrics_low_cardinality(self) -> None:
        status, _, body = self._get("/metrics")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("pmvmware_slo_good_minutes_total", text)
        self.assertIn("pmvmware_dark_hosts", text)
        self.assertNotIn("vm-batch-07", text)
        self.assertNotIn("naa.60002ac0", text)

    def test_all_three_ui_routes_and_catalog(self) -> None:
        for route in ("/esx", "/cluster", "/fleet", "/static/app.js", "/static/styles.css", "/api/vmware/catalog"):
            status, _, _ = self._get(route)
            self.assertEqual(status, 200, f"Route {route} failed")


if __name__ == "__main__":
    unittest.main()
