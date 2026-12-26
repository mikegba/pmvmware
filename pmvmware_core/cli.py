"""Operator CLI entry points: pmesx, pmvmcluster, pmvmfleet, and combined pmvmware."""

from __future__ import annotations

import argparse
import signal
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from .archive_replay import ArchiveVmwareSource
from .collectors import VmwareTelemetryHub
from .mock_scenarios import VALID_SCENARIOS, MockVmwareSource
from .pmapi_client import DEFAULT_PMPROXY_URL
from .pmapi_pool import BoundedPmapiPool, VmwareTargetAllowlist
from .posture_bridge import DEFAULT_KEV_CATALOG, DEFAULT_LIFECYCLE_CATALOG
from .web_server import build_server

_DEFAULT_PORTS = {
    "esx": 8781,
    "cluster": 8782,
    "fleet": 8783,
    "all": 8780,
}

_MOCK_ALLOWLIST_PATTERNS: Sequence[str] = (
    "esxi-*.prod.local",
    "cl-*",
    "vc-*",
)


def build_parser(default_scope: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=f"pmvmware ({default_scope})",
        description="Impact-first VMware vSphere and NSX observability dashboard over PCP PMAPI.",
    )
    parser.add_argument("--bind", default="127.0.0.1", help="HTTP bind address (default: 127.0.0.1)")
    parser.add_argument(
        "--port",
        type=int,
        default=_DEFAULT_PORTS.get(default_scope, 8780),
        help="HTTP listen port",
    )
    if default_scope == "all":
        parser.add_argument(
            "--serve",
            choices=("all", "esx", "cluster", "fleet"),
            default="all",
            help="Active route profile (default: all -> /fleet home)",
        )
    parser.add_argument("--pmproxy-url", default=DEFAULT_PMPROXY_URL, help="PCP pmproxy base URL")
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="Allowlisted pmcd hostspec or anchored glob pattern (repeatable)",
    )
    parser.add_argument("--inventory-file", type=Path, default=None, help="Path to pmfleet.inventory.v1 JSON manifest")
    parser.add_argument(
        "--mock-scenario",
        choices=VALID_SCENARIOS,
        default=None,
        help="Run offline deterministic 20-second cascading replay fixture",
    )
    parser.add_argument(
        "--archive-file",
        type=Path,
        default=None,
        help="Path to offline JSONL 20-second replay archive (requires --allow-archive-dir)",
    )
    parser.add_argument(
        "--allow-archive-dir",
        type=Path,
        default=None,
        help="Fail-closed base directory that --archive-file must resolve within (symlinks refused)",
    )
    parser.add_argument("--tick-seconds", type=int, default=20, help="Polling interval in seconds (default: 20)")
    parser.add_argument("--wallboard", action="store_true", default=False, help="Enable Wallboard RBAC redaction")
    parser.add_argument("--posture-out", type=Path, default=None, help="Atomic Plane C pmdajson output path")
    parser.add_argument("--culprit-db", type=Path, default=None, help="Optional SQLite WAL ring DB for Plane B culprits")
    parser.add_argument("--headless", action="store_true", default=False, help="Run polling without opening a browser")
    parser.add_argument(
        "--lifecycle-catalog",
        type=Path,
        default=DEFAULT_LIFECYCLE_CATALOG,
        help="Offline ESXi/vCenter build lifecycle catalog JSON",
    )
    parser.add_argument(
        "--kev-catalog",
        type=Path,
        default=DEFAULT_KEV_CATALOG,
        help="Offline VMSA/KEV advisory catalog JSON",
    )
    return parser


def _run_scope(default_scope: str, argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser(default_scope)
    args = parser.parse_args(list(argv) if argv is not None else None)
    active_route = default_scope
    if default_scope == "all":
        active_route = "fleet" if args.serve == "all" else args.serve

    if args.mock_scenario and args.archive_file is not None:
        parser.error("--mock-scenario and --archive-file are mutually exclusive")
    if args.archive_file is not None and args.allow_archive_dir is None:
        parser.error("--archive-file requires --allow-archive-dir (fail-closed path confinement)")

    archive_src: Optional[ArchiveVmwareSource] = None
    if args.archive_file is not None:
        try:
            archive_src = ArchiveVmwareSource(
                args.archive_file,
                args.allow_archive_dir,
                tick_seconds=args.tick_seconds,
            )
        except (ValueError, PermissionError, FileNotFoundError) as exc:
            parser.error(f"invalid archive replay configuration: {exc}")

    patterns: List[str] = list(args.allow_host)
    if args.mock_scenario and not patterns and args.inventory_file is None:
        patterns.extend(_MOCK_ALLOWLIST_PATTERNS)
    elif archive_src is not None and not patterns and args.inventory_file is None:
        patterns.extend(archive_src.discovered_targets())

    if args.inventory_file is not None:
        allowlist = VmwareTargetAllowlist.from_inventory_file(
            args.inventory_file,
            extra_patterns=patterns,
        )
    else:
        allowlist = VmwareTargetAllowlist(patterns)

    mock_src = (
        MockVmwareSource(scenario=args.mock_scenario, tick_seconds=args.tick_seconds)
        if args.mock_scenario
        else None
    )
    pool = BoundedPmapiPool(allowlist, pmproxy_url=args.pmproxy_url)
    hub = VmwareTelemetryHub(
        mock_source=mock_src,
        archive_source=archive_src,
        pmapi_pool=pool,
        culprit_db=args.culprit_db,
        posture_out=args.posture_out,
        lifecycle_catalog_path=args.lifecycle_catalog,
        kev_catalog_path=args.kev_catalog,
        tick_seconds=args.tick_seconds,
    )
    hub.start()

    server = build_server(
        bind=args.bind,
        port=args.port,
        hub=hub,
        allowlist=allowlist,
        default_scope=active_route,
        wallboard=args.wallboard,
    )

    def _handle_signal(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    mode_desc = (
        f"mock={args.mock_scenario}"
        if args.mock_scenario
        else (f"archive={archive_src.archive_path.name}" if archive_src is not None else f"pmproxy={args.pmproxy_url}")
    )
    print(
        f"pmvmware ({active_route}) listening on http://{args.bind}:{args.port}/{active_route} [{mode_desc}]",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        hub.stop()
    return 0


def main_esx(argv: Optional[Sequence[str]] = None) -> int:
    return _run_scope("esx", argv)


def main_cluster(argv: Optional[Sequence[str]] = None) -> int:
    return _run_scope("cluster", argv)


def main_fleet(argv: Optional[Sequence[str]] = None) -> int:
    return _run_scope("fleet", argv)


def main_combined(argv: Optional[Sequence[str]] = None) -> int:
    return _run_scope("all", argv)


if __name__ == "__main__":
    raise SystemExit(main_combined(sys.argv[1:]))
