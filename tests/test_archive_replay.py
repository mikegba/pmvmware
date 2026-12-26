"""Unit tests for fail-closed JSONL archive replay and scope-accurate Plane A /metrics."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from pmvmware_core.archive_replay import ArchiveVmwareSource, load_jsonl_archive, validate_archive_path
from pmvmware_core.cli import _run_scope
from pmvmware_core.collectors import VmwareTelemetryHub
from pmvmware_core.mock_scenarios import MockVmwareSource
from pmvmware_core.pmapi_pool import BoundedPmapiPool, VmwareTargetAllowlist
from pmvmware_core.web_server import build_server


def _write_sample_jsonl(path: Path, scenario: str = "noisy_neighbor_cpu", ticks: int = 3) -> None:
    src = MockVmwareSource(scenario)
    lines = [json.dumps(src.next_tick()) for _ in range(ticks)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestArchiveReplayAndScopedMetrics(unittest.TestCase):
    def test_missing_allow_archive_dir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "sample.jsonl"
            _write_sample_jsonl(arch, ticks=1)
            with self.assertRaises(ValueError):
                validate_archive_path(arch, None)  # type: ignore[arg-type]
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    _run_scope("fleet", ["--archive-file", str(arch)])
            self.assertEqual(ctx.exception.code, 2)

    def test_path_traversal_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            allowed = base / "allowed"
            allowed.mkdir()
            outside = base / "secret.jsonl"
            _write_sample_jsonl(outside, ticks=1)
            traversal = allowed / ".." / "secret.jsonl"
            with self.assertRaises(PermissionError):
                load_jsonl_archive(traversal, allowed)

    def test_symlink_archive_and_symlink_base_dir_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp) / "allowed"
            allowed.mkdir()
            real_file = allowed / "good.jsonl"
            _write_sample_jsonl(real_file, ticks=1)

            # Deterministic mock-based check (runs even without Windows SeCreateSymbolicLinkPrivilege)
            orig_is_symlink = Path.is_symlink

            def _fake_file_symlink(p: Path) -> bool:
                if p == real_file:
                    return True
                return orig_is_symlink(p)

            with mock.patch.object(Path, "is_symlink", _fake_file_symlink):
                with self.assertRaises(PermissionError):
                    validate_archive_path(real_file, allowed)

            def _fake_dir_symlink(p: Path) -> bool:
                if p == allowed:
                    return True
                return orig_is_symlink(p)

            with mock.patch.object(Path, "is_symlink", _fake_dir_symlink):
                with self.assertRaises(PermissionError):
                    validate_archive_path(real_file, allowed)

            # Best-effort real OS symlink verification when permitted by host OS
            link_path = allowed / "link.jsonl"
            try:
                os.symlink(real_file, link_path)
            except OSError:
                return
            with self.assertRaises(PermissionError):
                load_jsonl_archive(link_path, allowed)

    def test_oversized_corrupt_binary_and_deeply_nested_archives_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp)
            arch = allowed / "big.jsonl"
            _write_sample_jsonl(arch, ticks=2)
            with self.assertRaises(ValueError):
                load_jsonl_archive(arch, allowed, max_bytes=128)

            bad_json = allowed / "corrupt.jsonl"
            bad_json.write_text("{not json\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl_archive(bad_json, allowed)

            no_ts = allowed / "no_ts.jsonl"
            no_ts.write_text('{"hosts": []}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl_archive(no_ts, allowed)

            empty = allowed / "empty.jsonl"
            empty.write_text("\n   \n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl_archive(empty, allowed)

            bad_utf8 = allowed / "binary.jsonl"
            bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
            with self.assertRaises(ValueError):
                load_jsonl_archive(bad_utf8, allowed)

            nested = allowed / "nested.jsonl"
            nested.write_text('{"a":' * 2000 + "1" + "}" * 2000 + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl_archive(nested, allowed)

    def test_discovered_targets_rejects_wildcard_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp)
            arch = allowed / "hostile.jsonl"
            frame = {
                "bucket_ts": 1700000000,
                "hosts": [
                    {"esxi_host": "*"},
                    {"esxi_host": "esxi-*.prod.local"},
                    {"esxi_host": "esxi-safe-01.prod.local"},
                ],
                "clusters": [
                    {"cluster_id": "cl-[0-9]"},
                    {"cluster_id": "cl-safe-01"},
                ],
            }
            arch.write_text(json.dumps(frame) + "\n", encoding="utf-8")
            src = ArchiveVmwareSource(arch, allowed)
            self.assertEqual(src.discovered_targets(), ["cl-safe-01", "esxi-safe-01.prod.local"])

    def test_valid_jsonl_archive_replay_and_monotonic_looping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp)
            arch = allowed / "replay.jsonl"
            _write_sample_jsonl(arch, scenario="noisy_neighbor_cpu", ticks=3)

            src = ArchiveVmwareSource(arch, allowed)
            self.assertEqual(src.tick_count, 3)
            targets = src.discovered_targets()
            self.assertIn("esxi-m2-04.prod.local", targets)
            self.assertIn("cl-m2-core-01", targets)

            # Hub seeds 3 ticks, then 4th poll wraps with strictly greater bucket_ts
            hub = VmwareTelemetryHub(archive_source=src)
            try:
                esx_before = hub.get_esx_snapshot(host="esxi-m2-04.prod.local")
                ts_before = esx_before["ts"]
                self.assertEqual(esx_before["slo"]["verdict"], "IMPAIRED")
                hub.poll_once()
                esx_after = hub.get_esx_snapshot(host="esxi-m2-04.prod.local")
                self.assertGreater(esx_after["ts"], ts_before)
            finally:
                hub.stop()

    def test_scope_accurate_openmetrics_for_esx_cluster_and_fleet(self) -> None:
        allowlist = VmwareTargetAllowlist(["esxi-*.prod.local", "cl-*"])
        hub = VmwareTelemetryHub(
            mock_source=MockVmwareSource("noisy_neighbor_cpu"),
            pmapi_pool=BoundedPmapiPool(allowlist),
        )
        server = build_server(bind="127.0.0.1", port=0, hub=hub, allowlist=allowlist, default_scope="esx")
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            def _fetch(path: str) -> tuple[int, str]:
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Host": f"127.0.0.1:{port}"})
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, resp.read().decode("utf-8")
                except urllib.error.HTTPError as exc:
                    try:
                        return exc.code, exc.read().decode("utf-8")
                    finally:
                        exc.close()

            # Default scope is esx -> must emit MODELLED proxy_psi metrics!
            st_esx, body_esx = _fetch("/metrics")
            self.assertEqual(st_esx, 200)
            self.assertIn('pmvmware_proxy_psi_pct{scope="esx",cluster_id="cl-m2-core-01",resource="cpu",source="MODELLED"}', body_esx)
            self.assertIn('pmvmware_slo_bad_minutes_total{scope="esx",cluster_id="cl-m2-core-01"}', body_esx)

            # Cluster scope -> emits cluster-scoped HA deficit and dark_hosts
            st_cl, body_cl = _fetch("/metrics?scope=cluster&cluster=cl-m2-core-01")
            self.assertEqual(st_cl, 200)
            self.assertIn('pmvmware_dark_hosts{scope="cluster",cluster_id="cl-m2-core-01",bucket="reporting"}', body_cl)
            self.assertIn('pmvmware_ha_failover_deficit{cluster_id="cl-m2-core-01"}', body_cl)

            # Fleet scope with Wallboard mode -> anonymizes edges uniquely (zero duplicate OpenMetrics series!)
            st_fl, body_fl = _fetch("/metrics?scope=fleet&mode=wallboard")
            self.assertEqual(st_fl, 200)
            self.assertNotIn("edge-m2-01", body_fl)
            edge_lines = [ln for ln in body_fl.splitlines() if ln.startswith("pmvmware_nsx_edge_dpdk_max_core_pct{")]
            self.assertEqual(len(edge_lines), 3)
            metric_keys = [ln.split(" ", 1)[0] for ln in edge_lines]
            self.assertEqual(len(metric_keys), len(set(metric_keys)), f"Duplicate OpenMetrics series: {metric_keys}")
            self.assertIn('nsx_edge="edge-1"', body_fl)

            # Invalid scope -> 400; unlisted host -> 403
            st_bad, _ = _fetch("/metrics?scope=invalid")
            self.assertEqual(st_bad, 400)
            st_ssrf, _ = _fetch("/metrics?scope=esx&host=169.254.169.254")
            self.assertEqual(st_ssrf, 403)
        finally:
            server.shutdown()
            server.server_close()
            hub.stop()


if __name__ == "__main__":
    unittest.main()
