"""Unit tests for NSX-to-vSphere join resolution and Dark-Host 6-bucket precedence."""

from __future__ import annotations

import unittest

from pmvmware_core.join_resolver import classify_dark_host, resolve_nsx_to_vsphere, summarize_dark_hosts


class TestJoinAndDarkHosts(unittest.TestCase):
    def test_nsx_10_59_and_10_60_join_and_fallback(self) -> None:
        vc_hosts = {
            "esxi-m2-01.prod.local": {"esxi_host": "esxi-m2-01.prod.local", "cluster_id": "cl-m2-core-01"},
            "esxi-m2-02.prod.local": {"esxi_host": "esxi-m2-02.prod.local", "cluster_id": "cl-m2-core-01"},
        }
        nsx_nodes = {
            "tn-opaque-uuid-1": {
                "host_fqdn": "esxi-m2-01.prod.local",
                "compute_collection_id": "vc-1:cl-m2-core-01",
            },
            "tn-esxi-m2-02": {
                # Older 430 build without 10:59/10:60
                "host_fqdn": "",
                "compute_collection_id": "",
            },
            "edge-baremetal-01": {
                "host_fqdn": "",
                "compute_collection_id": "",
            },
        }
        inv_tags = {"edge-baremetal-01": {"cluster_id": "cl-edge-dmz"}}
        resolved = resolve_nsx_to_vsphere(nsx_nodes, vc_hosts, inv_tags)

        self.assertEqual(resolved["tn-opaque-uuid-1"]["esxi_host"], "esxi-m2-01.prod.local")
        self.assertEqual(resolved["tn-opaque-uuid-1"]["match_method"], "nsx_10_59_fqdn")
        self.assertEqual(resolved["tn-esxi-m2-02"]["esxi_host"], "esxi-m2-02.prod.local")
        self.assertEqual(resolved["tn-esxi-m2-02"]["match_method"], "fallback_shortname")
        self.assertEqual(resolved["edge-baremetal-01"]["cluster_id"], "cl-edge-dmz")
        self.assertEqual(resolved["edge-baremetal-01"]["match_method"], "inventory_tag")

    def test_dark_host_stale_pmda_takes_highest_precedence(self) -> None:
        # Even if stale cached fields claim maintenance & disconnected, stale_pmda MUST win
        bucket = classify_dark_host(
            {
                "snapshot_age_sec": 75.0,
                "maintenance_mode": True,
                "connection_state": "disconnected",
            }
        )
        self.assertEqual(bucket, "stale_pmda")

    def test_dark_host_bucket_sum_invariant(self) -> None:
        hosts = [
            {"snapshot_age_sec": 90.0, "maintenance_mode": False, "connection_state": "connected"},
            {"snapshot_age_sec": 10.0, "maintenance_mode": True, "connection_state": "connected"},
            {"snapshot_age_sec": 10.0, "maintenance_mode": False, "connection_state": "notResponding"},
            {"snapshot_age_sec": 10.0, "maintenance_mode": False, "connection_state": "disconnected"},
            {"snapshot_age_sec": 10.0, "maintenance_mode": False, "connection_state": "connected", "esxi_direct_available": False},
            {"snapshot_age_sec": 10.0, "maintenance_mode": False, "connection_state": "connected", "esxi_direct_available": True},
        ]
        summary = summarize_dark_hosts(hosts)
        self.assertEqual(summary.total, len(hosts))
        self.assertEqual(summary.stale_pmda, 1)
        self.assertEqual(summary.maintenance, 1)
        self.assertEqual(summary.not_responding, 1)
        self.assertEqual(summary.disconnected, 1)
        self.assertEqual(summary.lockdown_limited, 1)
        self.assertEqual(summary.reporting, 1)
        self.assertEqual(summary.active_denominator, 5)


if __name__ == "__main__":
    unittest.main()
