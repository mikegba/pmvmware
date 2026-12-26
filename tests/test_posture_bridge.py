"""Unit tests for Plane C Six-Lens posture evaluation and atomic pmdajson writer."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from pmvmware_core.posture_bridge import (
    MAX_POSTURE_BYTES,
    evaluate_six_lens_posture,
    flatten_posture_for_pmdajson,
    write_posture_json_atomic,
)


class TestPostureBridge(unittest.TestCase):
    def test_six_lens_separation_and_pmhost_schema_parity(self) -> None:
        posture = evaluate_six_lens_posture(
            lens1_verdict="UNIMPAIRED",
            hosts=[
                {"esxi_build": "21424296", "ssh_enabled": True, "lockdown_mode": False},
            ],
            ha_failover_deficit=1,
            cert_expiry_days=10,
            active_alarms_red=2,
            poll_consecutive_failures=0,
            host_perf_shed=True,
            now_ts=1798200000,
        )
        # Lens 1 stays green while Lenses 2-6 report latent risks
        self.assertEqual(posture.lens1_impact, "Unimpaired")
        self.assertEqual(posture.lens2_software, "End of life")
        self.assertEqual(posture.lens3_patch, "Critically exposed")
        self.assertEqual(posture.lens4_config, "Fragile")
        self.assertEqual(posture.lens5_security, "Weak")
        self.assertEqual(posture.lens6_observability, "Partial")

        flat = flatten_posture_for_pmdajson(posture)
        self.assertEqual(flat["schema"], "pmhost.pmdajson_posture.v1")
        for key in (
            "lens2_software_rung",
            "lens3_patch_rung",
            "lens4_config_rung",
            "lens5_security_rung",
            "lens6_observability_rung",
            "days_to_eos",
            "reboot_pending",
            "kev_count",
            "patch_latency_days",
            "failed_controls_count",
        ):
            self.assertIn(key, flat)

    def test_atomic_write_size_cap_and_symlink_refusal(self) -> None:
        posture = evaluate_six_lens_posture(
            lens1_verdict="UNIMPAIRED",
            hosts=[{"esxi_build": "24280767", "ssh_enabled": False, "lockdown_mode": True}],
            now_ts=1798200000,
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "pmhost_posture.json"
            written = write_posture_json_atomic(posture, out)
            raw = written.read_bytes()
            self.assertLessEqual(len(raw), MAX_POSTURE_BYTES)
            parsed = json.loads(raw.decode("utf-8"))
            self.assertEqual(parsed["schema"], "pmhost.pmdajson_posture.v1")

            link = Path(td) / "symlink_posture.json"
            try:
                os.symlink(out, link)
            except OSError:
                # Unprivileged Windows accounts may not have SeCreateSymbolicLinkPrivilege
                return
            with self.assertRaises(ValueError):
                write_posture_json_atomic(posture, link)


if __name__ == "__main__":
    unittest.main()
