"""Tests for pmvmware Windows deploy & autostart scripts."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WIN_DEPLOY = REPO_ROOT / "deploy" / "windows"

EXPECTED_FILES = (
    "Start-Pmvmware.ps1",
    "Stop-Pmvmware.ps1",
    "Get-PmvmwareStatus.ps1",
    "Register-PmvmwareTask.ps1",
    "README.md",
)

HOST_PATH_RE = re.compile(r"C:\\Users\\[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+")


class TestDeployScripts(unittest.TestCase):
    def test_windows_deploy_scripts_exist_and_have_no_host_paths(self) -> None:
        for name in EXPECTED_FILES:
            p = WIN_DEPLOY / name
            self.assertTrue(p.is_file(), f"Missing deploy script/doc: {p}")
            text = p.read_text(encoding="utf-8")
            self.assertIsNone(
                HOST_PATH_RE.search(text),
                f"Hardcoded host path found in {p}",
            )

    def test_start_script_defaults_to_simulated_and_supports_live(self) -> None:
        text = (WIN_DEPLOY / "Start-Pmvmware.ps1").read_text(encoding="utf-8")
        self.assertIn("mock_pmproxy", text)
        self.assertIn("sim_inventory.json", text)
        self.assertIn("[switch]$Live", text)
        self.assertIn("[switch]$Foreground", text)

    def test_register_task_supports_atlogon_atstartup_and_unregister(self) -> None:
        text = (WIN_DEPLOY / "Register-PmvmwareTask.ps1").read_text(encoding="utf-8")
        self.assertIn("New-ScheduledTaskTrigger -AtLogOn", text)
        self.assertIn("New-ScheduledTaskTrigger -AtStartup", text)
        self.assertIn("[switch]$AtStartup", text)
        self.assertIn("[switch]$Unregister", text)
        self.assertIn("[switch]$Live", text)


if __name__ == "__main__":
    unittest.main()
