"""Generate deterministic 20-second JSONL replay archives and sim inventory manifests."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from .sim_estate import ENTERPRISE_SCENARIOS, EnterpriseEstateSimulator


def write_archive_jsonl(
    output_path: Path,
    *,
    scenario: str = "multi_fault_storm",
    ticks: int = 30,
    fault_start: int = 5,
    fault_end: int = 22,
    seed: int = 2026,
) -> int:
    """Write a deterministic nominal -> fault -> recovery 20-second JSONL replay archive."""
    if scenario not in ENTERPRISE_SCENARIOS:
        raise ValueError(f"Unknown scenario {scenario!r}")
    if ticks < 1 or ticks > 4320:
        raise ValueError("ticks must be in 1..4320")

    sim = EnterpriseEstateSimulator(scenario="nominal", seed=seed)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    written = 0
    with output_path.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(ticks):
            if i == fault_start and scenario != "nominal":
                sim.set_scenario(scenario)
            elif i == fault_end and scenario != "nominal":
                sim.clear_fault("all")
            frame = sim.current_snapshot() if i == 0 else sim.next_tick()
            # Stamp explicit archive schema and strip internal simulator-only map
            frame.pop("vcenters", None)
            frame["schema"] = "pmvmware.archive.v1"
            fh.write(json.dumps(frame, separators=(",", ":")) + "\n")
            written += 1
    return written


def write_sim_inventory(output_path: Path, *, seed: int = 2026) -> Path:
    """Write the pmfleet.inventory.v1 JSON manifest for the simulated enterprise estate."""
    sim = EnterpriseEstateSimulator(scenario="nominal", seed=seed)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = sim.build_inventory_manifest()
    output_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return output_path


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pmvmware-gen-archive",
        description="Generate deterministic 20-second JSONL replay archives and sim inventory manifests.",
    )
    parser.add_argument("--output", type=Path, required=True, help="Output JSONL archive path")
    parser.add_argument("--scenario", choices=ENTERPRISE_SCENARIOS, default="multi_fault_storm")
    parser.add_argument("--ticks", type=int, default=30, help="Number of 20-second ticks (default: 30)")
    parser.add_argument("--fault-start", type=int, default=5, help="Tick index to activate fault (default: 5)")
    parser.add_argument("--fault-end", type=int, default=22, help="Tick index to clear fault (default: 22)")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--inventory-out", type=Path, default=None, help="Optional pmfleet.inventory.v1 output path")
    args = parser.parse_args(list(argv) if argv is not None else None)

    count = write_archive_jsonl(
        args.output,
        scenario=args.scenario,
        ticks=args.ticks,
        fault_start=args.fault_start,
        fault_end=args.fault_end,
        seed=args.seed,
    )
    print(f"Wrote {count} 20-second ticks ({args.scenario}) -> {args.output}", flush=True)
    if args.inventory_out is not None:
        write_sim_inventory(args.inventory_out, seed=args.seed)
        print(f"Wrote sim inventory -> {args.inventory_out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
