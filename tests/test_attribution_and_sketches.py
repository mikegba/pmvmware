"""Unit tests for TDigest, CohortBitmapIndex, G-test attribution, and SQLite CulpritStore."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pmvmware_core.attribution import attribute_vmware_cohorts
from pmvmware_core.culprit_store import CulpritStore
from pmvmware_core.models import CanonicalJoinKeys, VmwareEntityRecord
from pmvmware_core.sketches import CohortBitmapIndex, TDigest


class TestAttributionAndSketches(unittest.TestCase):
    def test_tdigest_ribbon_and_overflow(self) -> None:
        td = TDigest()
        for v in [2.0, 4.0, 6.0, 8.0, 10.0, 12.0, 65.0]:
            td.add(v)
        rib = td.ribbon(axis_max=50.0)
        self.assertEqual(rib["count"], 7)
        self.assertTrue(rib["overflow"])
        self.assertEqual(rib["max"], 65.0)
        self.assertLessEqual(rib["p50"], rib["p95"])

    def test_bitmap_index_and_gtest_correlated_cohort(self) -> None:
        entities = []
        bad_ids = []
        for i in range(24):
            sku = "PowerEdge R760" if i < 4 else "ProLiant DL380 Gen11"
            rec = VmwareEntityRecord(
                entity_id=f"h-{i}",
                entity_type="esxi_host",
                keys=CanonicalJoinKeys(esxi_host=f"esxi-{i}.prod", cluster_id="cl-1"),
                tags={"hardware_sku": sku, "esxi_build": "23794027"},
            )
            entities.append(rec)
            if i < 4:
                bad_ids.append(rec.entity_id)

        idx = CohortBitmapIndex()
        idx.rebuild(entities)
        self.assertEqual(len(idx.filter_ids({"hardware_sku": "PowerEdge R760"})), 4)

        attr = attribute_vmware_cohorts(entities, bad_ids)
        self.assertEqual(attr["classification"], "CORRELATED_COHORT_INCIDENT")
        self.assertIn("hardware_sku=PowerEdge R760", attr["top_factors"][0]["attribute"])

    def test_sqlite_culprit_store_bounded_eviction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "culprits.db"
            store = CulpritStore(db_path=db, max_rows=100)
            try:
                for tick in range(10):
                    items = [
                        {
                            "entity_type": "vm",
                            "entity_id": f"vm-{i}",
                            "parent_host": "esxi-01",
                            "cluster_id": "cl-1",
                            "resource": "cpu",
                            "score": float(i + tick),
                            "metrics": {"cpu_ready_pct": float(i)},
                        }
                        for i in range(15)
                    ]
                    store.record(1798200000 + tick * 20, "esx", items)
                top = store.latest("esx", k=5, parent_host="esxi-01")
                self.assertEqual(len(top), 5)
                self.assertGreaterEqual(top[0]["score"], top[-1]["score"])
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
