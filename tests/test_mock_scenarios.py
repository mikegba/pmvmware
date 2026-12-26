"""Unit tests across all 6 declarative 20-second cascading-failure replay scenarios."""

from __future__ import annotations

import unittest

from pmvmware_core.collectors import VmwareTelemetryHub
from pmvmware_core.mock_scenarios import VALID_SCENARIOS, MockVmwareSource


class TestMockScenarios(unittest.TestCase):
    def test_nominal_steady_good_and_idle_lun_non_breach(self) -> None:
        hub = VmwareTelemetryHub(mock_source=MockVmwareSource("nominal"))
        try:
            snap = hub.get_esx_snapshot(host="esxi-m2-04.prod.local")
            self.assertEqual(snap["slo"]["verdict"], "UNIMPAIRED")
            self.assertEqual(snap["slo"]["bad_minutes"], 0)
            fleet = hub.get_fleet_summary()
            self.assertEqual(fleet["dark_hosts"]["maintenance"], 1)
            self.assertEqual(sum(fleet["dark_hosts"].values()), 24)
        finally:
            hub.stop()

    def test_apd_cascade_forces_100_storage_psi_and_ha_deficit(self) -> None:
        hub = VmwareTelemetryHub(mock_source=MockVmwareSource("apd_cascade"))
        try:
            # 4 initial ticks puts us inside tick 3 (APD active)
            cl = hub.get_cluster_snapshot(cluster_id="cl-m2-core-01")
            self.assertEqual(cl["ha"]["failover_deficit"], 1)
            self.assertEqual(cl["ha"]["isolated_hosts"], 1)
            self.assertIn(cl["slo"]["verdict"], ("IMPAIRED", "FAILING"))
        finally:
            hub.stop()

    def test_noisy_neighbor_cpu_attributes_vm_culprit(self) -> None:
        hub = VmwareTelemetryHub(mock_source=MockVmwareSource("noisy_neighbor_cpu"))
        try:
            esx = hub.get_esx_snapshot(host="esxi-m2-04.prod.local")
            self.assertEqual(esx["slo"]["verdict"], "IMPAIRED")
            self.assertEqual(esx["proxy_psi"]["cpu"]["source"], "MODELLED")
            culp = hub.get_culprits(scope="esx", target="esxi-m2-04.prod.local")
            self.assertEqual(culp["items"][0]["entity_id"], "vm-batch-07")
        finally:
            hub.stop()

    def test_vsan_congestion_gtest_attributes_hardware_sku(self) -> None:
        hub = VmwareTelemetryHub(mock_source=MockVmwareSource("vsan_congestion"))
        try:
            cl = hub.get_cluster_snapshot(cluster_id="cl-edc-core-01")
            self.assertEqual(cl["vsan"]["health_status"], "red")
            self.assertEqual(cl["attribution"]["classification"], "CORRELATED_COHORT_INCIDENT")
            top_attrs = [f["attribute"] for f in cl["attribution"]["top_factors"]]
            self.assertTrue(any("PowerEdge R760" in a for a in top_attrs))
        finally:
            hub.stop()

    def test_nsx_dpdk_pin_catches_single_core_saturation(self) -> None:
        hub = VmwareTelemetryHub(mock_source=MockVmwareSource("nsx_dpdk_pin"))
        try:
            fleet = hub.get_fleet_summary()
            self.assertIn(fleet["fleet_slo"]["verdict"], ("IMPAIRED", "FAILING"))
            self.assertEqual(fleet["nsx"]["bfd_tunnels_down"], 4)
            edge0 = next(e for e in fleet["nsx"]["edges"] if e["edge_id"] == "edge-m2-01")
            self.assertEqual(edge0["cpu_max_core_pct"], 99.0)
            self.assertEqual(edge0["cpu_avg_core_pct"], 24.0)
        finally:
            hub.stop()

    def test_lockdown_and_shed_fixed_300s_cooldown(self) -> None:
        src = MockVmwareSource("lockdown_and_shed")
        hub = VmwareTelemetryHub(mock_source=src)
        try:
            # Initial 4 ticks -> tick 3 trips 2.82s latency; poll once more -> tick 4 has host_perf_shed=True
            hub.poll_once()
            cl = hub.get_cluster_snapshot(cluster_id="cl-edc-core-01")
            self.assertEqual(cl["dark_hosts"]["lockdown_limited"], 4)
            self.assertTrue(cl["watchdog"]["host_perf_shed"])

            dd = hub.drilldown_host("esxi-edc-01.prod.local")
            self.assertEqual(dd["status"], "unavailable_lockdown")
            self.assertEqual(dd["message"], "Unavailable (ESXi direct polling disabled)")
            self.assertEqual(dd["culprits"], [])

            # Advance past 300s cooldown (15 ticks total from tick 3 -> tick 18 recovers)
            for _ in range(14):
                hub.poll_once()
            cl_after = hub.get_cluster_snapshot(cluster_id="cl-edc-core-01")
            self.assertFalse(cl_after["watchdog"]["host_perf_shed"])
        finally:
            hub.stop()

    def test_all_six_scenarios_registered(self) -> None:
        self.assertEqual(len(VALID_SCENARIOS), 6)


if __name__ == "__main__":
    unittest.main()
