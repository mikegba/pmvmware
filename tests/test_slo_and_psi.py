"""Unit tests for 20-second Good-Minute SLO engine and MODELLED Proxy PSI math."""

from __future__ import annotations

import unittest

from pmvmware_core.models import IntervalVerdict
from pmvmware_core.slo_engine import (
    VmwareSloEngine,
    align_bucket_ts,
    compute_proxy_psi,
    rollup_minute,
)


class TestSloAndProxyPsi(unittest.TestCase):
    def test_20s_bucket_alignment(self) -> None:
        self.assertEqual(align_bucket_ts(1798200019.9), 1798200000)
        self.assertEqual(align_bucket_ts(1798200020.0), 1798200020)

    def test_proxy_psi_modelled_tags_and_iops_floor(self) -> None:
        # Idle LUN (< 10 IOPS) with 40ms probe latency must NOT produce high storage PSI
        psi, flags = compute_proxy_psi(
            {
                "cpu_ready_pct": 4.0,
                "cpu_costop_pct": 0.5,
                "storage_gavg_ms": 40.0,
                "storage_total_iops": 3.0,
                "paths_active": 4,
                "paths_dead": 0,
            }
        )
        self.assertEqual(flags["cpu"], "MODELLED")
        self.assertEqual(flags["storage"], "MODELLED")
        self.assertEqual(psi["cpu"], 4.0)
        self.assertEqual(psi["storage"], 0.0)

    def test_apd_bypasses_iops_floor_and_forces_100_psi(self) -> None:
        psi, _ = compute_proxy_psi(
            {
                "storage_gavg_ms": 0.0,
                "storage_total_iops": 0.0,
                "paths_active": 0,
                "paths_dead": 2,
            }
        )
        self.assertEqual(psi["storage"], 100.0)

    def test_stale_over_60s_is_unknown_never_zero_filled(self) -> None:
        eng = VmwareSloEngine()
        v = eng.evaluate_interval(1798200000, {"snapshot_age_sec": 65.0, "cpu_ready_pct": 0.0})
        self.assertEqual(v.state, "unknown")
        self.assertIsNone(v.proxy_psi["cpu"])
        self.assertIsNone(v.proxy_psi["storage"])

    def test_minute_rollup_bad_takes_precedence_over_unknown(self) -> None:
        # 1 bad tick + 2 unknown ticks MUST roll up to 'bad', never masked as 'unknown'
        bad = IntervalVerdict(1798200000, "bad", ("cpu_ready_pct=15.0%",), {"cpu": 15.0}, {"cpu": "MODELLED"})
        unk1 = IntervalVerdict(1798200020, "unknown", ("stale",), {"cpu": None}, {"cpu": "MODELLED"})
        unk2 = IntervalVerdict(1798200040, "unknown", ("stale",), {"cpu": None}, {"cpu": "MODELLED"})
        m = rollup_minute(1798200000, [bad, unk1, unk2])
        self.assertEqual(m.state, "bad")
        self.assertEqual(m.bad_ticks, 1)
        self.assertEqual(m.unknown_ticks, 2)

    def test_minute_rollup_two_unknown_with_no_bad_is_unknown(self) -> None:
        good = IntervalVerdict(1798200000, "good", (), {"cpu": 1.0}, {"cpu": "MODELLED"})
        unk1 = IntervalVerdict(1798200020, "unknown", ("stale",), {"cpu": None}, {"cpu": "MODELLED"})
        unk2 = IntervalVerdict(1798200040, "unknown", ("stale",), {"cpu": None}, {"cpu": "MODELLED"})
        m = rollup_minute(1798200000, [good, unk1, unk2])
        self.assertEqual(m.state, "unknown")

    def test_host_perf_shed_without_direct_esxi_marks_unknown(self) -> None:
        eng = VmwareSloEngine()
        v = eng.evaluate_interval(
            1798200000,
            {
                "snapshot_age_sec": 10.0,
                "responding": 1,
                "host_perf_shed": True,
                "esxi_direct_available": False,
                "cpu_ready_pct": None,
                "cpu_costop_pct": None,
            },
        )
        self.assertEqual(v.state, "unknown")
        self.assertIsNone(v.proxy_psi["cpu"])

    def test_cohort_quorum_gate_small_and_large_estates(self) -> None:
        eng = VmwareSloEngine()
        # Small cluster (<20 active): >=1 bad host breaches
        v_small = eng.evaluate_interval(
            1798200000,
            {"snapshot_age_sec": 10.0, "cohort_active_hosts": 12, "cohort_bad_hosts": 1},
        )
        self.assertEqual(v_small.state, "bad")
        self.assertTrue(any("cohort_bad_hosts" in r for r in v_small.breach_reasons))

        # Large estate (>=20 active): <=0.5% bad stays good, >0.5% breaches
        v_ok = eng.evaluate_interval(
            1798200020,
            {"snapshot_age_sec": 10.0, "cohort_active_hosts": 200, "cohort_bad_hosts": 1},
        )
        self.assertEqual(v_ok.state, "good")
        v_bad = eng.evaluate_interval(
            1798200040,
            {"snapshot_age_sec": 10.0, "cohort_active_hosts": 200, "cohort_bad_hosts": 2},
        )
        self.assertEqual(v_bad.state, "bad")

    def test_ha_nsx_and_apd_interval_breaches(self) -> None:
        eng = VmwareSloEngine()
        v_ha = eng.evaluate_interval(
            1798200000,
            {"snapshot_age_sec": 10.0, "ha_enabled": True, "ha_failover_deficit": 1, "ha_heartbeat_datastores": 1},
        )
        self.assertEqual(v_ha.state, "bad")
        self.assertIn("ha_failover_deficit=1", v_ha.breach_reasons)
        self.assertIn("ha_heartbeat_datastores=1", v_ha.breach_reasons)

        v_nsx = eng.evaluate_interval(
            1798200020,
            {"snapshot_age_sec": 10.0, "nsx_control_plane_status": "DEGRADED", "edge_dpdk_max_core_pct": 92.0},
        )
        self.assertEqual(v_nsx.state, "bad")
        self.assertTrue(any("nsx_edge_dpdk_max_core" in r for r in v_nsx.breach_reasons))

        v_apd = eng.evaluate_interval(
            1798200040,
            {"snapshot_age_sec": 10.0, "paths_active": 0, "paths_dead": 2, "storage_total_iops": 0.0},
        )
        self.assertEqual(v_apd.state, "bad")
        self.assertIn("lun_all_paths_down", v_apd.breach_reasons)
        self.assertEqual(v_apd.proxy_psi["storage"], 100.0)


if __name__ == "__main__":
    unittest.main()
