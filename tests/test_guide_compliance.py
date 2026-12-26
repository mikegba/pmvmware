"""CI lint & compliance tests enforcing Host and Platform Health Dashboards Design & Layout Guide."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from pmvmware_core.metrics_catalog import VMWARE_METRIC_CATALOG
from pmvmware_core.slo_engine import VmwareSloEngine, compute_proxy_psi

_UI_DIR = Path(__file__).resolve().parent.parent / "pmvmware_core" / "ui"


class TestDesignAndLayoutGuideCompliance(unittest.TestCase):
    def test_metric_registry_ci_lint_rules(self) -> None:
        required_keys = (
            "pmid",
            "type",
            "sem",
            "subsystem",
            "lens",
            "units",
            "bad_direction",
            "aggregation",
            "runbook",
            "formula",
            "helptext",
        )
        for name, meta in VMWARE_METRIC_CATALOG.items():
            for key in required_keys:
                self.assertIn(key, meta, f"{name} missing required registry key {key!r}")
                self.assertTrue(str(meta[key]).strip(), f"{name} has blank {key!r}")
            if meta["lens"] == "lens1_impact":
                self.assertIsNotNone(meta.get("degraded_threshold"), f"{name} missing degraded_threshold")
                self.assertIsNotNone(meta.get("impaired_threshold"), f"{name} missing impaired_threshold")
        # Counter-derived latency must be labelled as a mean
        gavg = VMWARE_METRIC_CATALOG["nextgen_vmware_esxi.storage.lun.gavg_read_ms"]
        self.assertTrue(gavg.get("is_mean"))
        self.assertIn("mean", gavg["units"].lower())

    def test_host_memory_state_enum_parity_with_428_pmda(self) -> None:
        # 428 PMDA emits 0=high, 1=soft, 2=hard, 3=low -> Hard(2) must breach and yield >=75% PSI
        psi, _ = compute_proxy_psi({"host_memory_state": 2})
        self.assertEqual(psi["mem"], 75.0)
        eng = VmwareSloEngine()
        v = eng.evaluate_interval(1798200000, {"snapshot_age_sec": 10.0, "host_memory_state": 2})
        self.assertEqual(v.state, "bad")
        self.assertIn("host_memory_state=2", v.breach_reasons)

    def test_unknown_share_over_5pct_flags_low_confidence(self) -> None:
        eng = VmwareSloEngine()
        # 1 unknown minute out of 1 total minute -> 100% unknown -> low_confidence=True
        eng.evaluate_interval(1798200000, {"snapshot_age_sec": 95.0})
        summary = eng.summarize_window("15m")
        self.assertGreater(summary["unknown_pct"], 5.0)
        self.assertTrue(summary["low_confidence"])

    def test_canonical_band_order_csp_and_guide_ui_elements(self) -> None:
        html = (_UI_DIR / "index.html").read_text(encoding="utf-8")
        # Strict CSP: zero inline style= or on*= attributes
        self.assertIsNone(re.search(r'\sstyle\s*=', html, re.IGNORECASE))
        self.assertIsNone(re.search(r'\son[a-z]+\s*=', html, re.IGNORECASE))

        # Canonical subsystem order: Memory -> CPU -> Storage -> Network
        pos_mem = html.index('id="mem-panel"')
        pos_cpu = html.index('id="cpu-panel"')
        pos_sto = html.index('id="storage-panel"')
        pos_net = html.index('id="net-panel"')
        self.assertLess(pos_mem, pos_cpu)
        self.assertLess(pos_cpu, pos_sto)
        self.assertLess(pos_sto, pos_net)

        # Mandatory Guide elements: header coverage/clock, glossary, headroom, collapsed context, (mean) label
        for required_id in (
            'id="meta-coverage"',
            'id="meta-clock"',
            'id="glossary-modal"',
            'id="confidence-pill"',
            'id="headroom-strip"',
            'id="hypothesis-box"',
            'id="context-details"',
        ):
            self.assertIn(required_id, html)
        self.assertIn("(mean)", html.lower())


if __name__ == "__main__":
    unittest.main()
