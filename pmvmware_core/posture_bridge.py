"""Plane C Six-Lens evaluator and atomic pmdajson exporter (pmhost.pmdajson_posture.v1 compatible)."""

from __future__ import annotations

import datetime as _dt
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .models import SixLensPosture

_CATALOG_DIR = Path(__file__).resolve().parent / "catalogs"
DEFAULT_LIFECYCLE_CATALOG = _CATALOG_DIR / "build_lifecycle.json"
DEFAULT_KEV_CATALOG = _CATALOG_DIR / "vmsa_kev_catalog.json"

MAX_POSTURE_BYTES = 2048

_LENS_RUNGS: Dict[str, Tuple[str, str, str]] = {
    "software": ("Current", "Lagging", "End of life"),
    "patch": ("Patched", "Exposed", "Critically exposed"),
    "config": ("Sound", "Fragile", "Hazardous"),
    "security": ("Hardened", "Baseline", "Weak"),
    "observability": ("Diagnosable", "Partial", "Blind"),
}


def load_json_catalog(path: Path) -> Dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data if isinstance(data, dict) else {}


def _state_to_rung(lens_key: str, state: str) -> int:
    rungs = _LENS_RUNGS[lens_key]
    low = (state or "").strip().lower()
    for idx, label in enumerate(rungs):
        if label.lower() == low:
            return idx
    return 0


def _parse_build_int(build_str: Any) -> Optional[int]:
    try:
        return int(str(build_str).strip())
    except (TypeError, ValueError):
        return None


def evaluate_six_lens_posture(
    *,
    lens1_verdict: str,
    hosts: Sequence[Mapping[str, Any]],
    ha_failover_deficit: int = 0,
    ha_heartbeat_datastores: Optional[int] = None,
    vsan_health_status: str = "green",
    cert_expiry_days: Optional[int] = None,
    active_alarms_red: int = 0,
    max_snapshot_age_sec: int = 0,
    poll_consecutive_failures: int = 0,
    max_snapshot_age_poll_sec: float = 0.0,
    indom_truncated: bool = False,
    host_perf_shed: bool = False,
    lifecycle_catalog: Optional[Mapping[str, Any]] = None,
    kev_catalog: Optional[Mapping[str, Any]] = None,
    now_ts: Optional[int] = None,
) -> SixLensPosture:
    """Evaluate Lenses 2-6 strictly separated from Lens 1 live impact."""
    ts = int(now_ts if now_ts is not None else time.time())
    lc = lifecycle_catalog if lifecycle_catalog is not None else load_json_catalog(DEFAULT_LIFECYCLE_CATALOG)
    kc = kev_catalog if kev_catalog is not None else load_json_catalog(DEFAULT_KEV_CATALOG)

    # Lens 1 mapping
    v_up = (lens1_verdict or "UNIMPAIRED").upper()
    lens1 = {
        "UNIMPAIRED": "Unimpaired",
        "DEGRADED": "Degraded",
        "IMPAIRED": "Impaired",
        "FAILING": "Failing",
        "UNKNOWN": "Degraded",
    }.get(v_up, "Degraded")

    # Lens 2: Software currency from ESXi build lifecycle catalog
    builds_map = lc.get("builds") if isinstance(lc.get("builds"), dict) else {}
    lens2 = "Current"
    min_days_eos: Optional[int] = None
    today = _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).date()
    for h in hosts:
        b = str(h.get("esxi_build") or h.get("build") or "").strip()
        if not b:
            continue
        info = builds_map.get(b)
        if isinstance(info, dict):
            st = str(info.get("state") or "Current")
            if _state_to_rung("software", st) > _state_to_rung("software", lens2):
                lens2 = st
            eos_raw = info.get("eos_date")
            if eos_raw:
                try:
                    eos_date = _dt.date.fromisoformat(str(eos_raw))
                    delta = (eos_date - today).days
                    min_days_eos = delta if min_days_eos is None else min(min_days_eos, delta)
                except ValueError:
                    pass
        else:
            if _state_to_rung("software", "Lagging") > _state_to_rung("software", lens2):
                lens2 = "Lagging"

    # Lens 3: Patch & security currency from local offline VMSA/KEV catalog
    advisories = kc.get("advisories") if isinstance(kc.get("advisories"), list) else []
    matched_kevs: List[str] = []
    exposed_non_kev = False
    for h in hosts:
        b_int = _parse_build_int(h.get("esxi_build") or h.get("build"))
        if b_int is None:
            continue
        for adv in advisories:
            if not isinstance(adv, dict):
                continue
            fixed_min = _parse_build_int(adv.get("fixed_min_build"))
            if fixed_min is not None and b_int < fixed_min:
                adv_id = str(adv.get("cve") or adv.get("id") or "VMSA-UNKNOWN")
                if adv.get("kev"):
                    if adv_id not in matched_kevs:
                        matched_kevs.append(adv_id)
                else:
                    exposed_non_kev = True

    if matched_kevs:
        lens3 = "Critically exposed"
    elif exposed_non_kev:
        lens3 = "Exposed"
    else:
        lens3 = "Patched"

    # Lens 4: Configuration posture (HA, vSAN, cert expiry, red alarms, snapshots)
    amplifiers: List[str] = []
    cfg_rung = 0
    if ha_failover_deficit > 0:
        amplifiers.append(f"ha_failover_deficit={ha_failover_deficit}")
        cfg_rung = max(cfg_rung, 2 if ha_failover_deficit >= 2 else 1)
    if ha_heartbeat_datastores is not None and ha_heartbeat_datastores < 2:
        amplifiers.append(f"ha_heartbeat_datastores={ha_heartbeat_datastores}")
        cfg_rung = max(cfg_rung, 1)
    vsan_low = (vsan_health_status or "green").strip().lower()
    if vsan_low == "red":
        amplifiers.append("vsan_health=red")
        cfg_rung = max(cfg_rung, 2)
    elif vsan_low == "yellow":
        amplifiers.append("vsan_health=yellow")
        cfg_rung = max(cfg_rung, 1)
    if cert_expiry_days is not None and cert_expiry_days < 30:
        amplifiers.append(f"cert_expiry_days={cert_expiry_days}")
        cfg_rung = max(cfg_rung, 2 if cert_expiry_days < 7 else 1)
    if active_alarms_red > 0:
        amplifiers.append(f"active_alarms_red={active_alarms_red}")
        cfg_rung = max(cfg_rung, 1)
    if max_snapshot_age_sec > 259200:  # > 72 hours
        amplifiers.append(f"snapshot_age_hours={max_snapshot_age_sec // 3600}")
        cfg_rung = max(cfg_rung, 1)
    lens4 = _LENS_RUNGS["config"][cfg_rung]

    # Lens 5: Security & defensiveness (SSH enabled, Lockdown Mode disabled)
    failed_controls: List[str] = []
    ssh_count = sum(1 for h in hosts if bool(h.get("ssh_enabled")))
    lockdown_off_count = sum(1 for h in hosts if h.get("lockdown_mode") is False or h.get("lockdown_mode") == 0)
    if ssh_count > 0:
        failed_controls.append(f"esxi_ssh_enabled_hosts={ssh_count}")
    if lockdown_off_count > 0:
        failed_controls.append(f"esxi_lockdown_disabled_hosts={lockdown_off_count}")
    if ssh_count > 0 and lockdown_off_count > 0:
        lens5 = "Weak"
    elif ssh_count > 0 or lockdown_off_count > 0:
        lens5 = "Baseline"
    else:
        lens5 = "Hardened"

    # Lens 6: Observability posture (PMDA poll errors, staleness, truncation, shed)
    obs_gaps: List[str] = []
    obs_rung = 0
    if poll_consecutive_failures >= 3 or max_snapshot_age_poll_sec > 60.0:
        obs_gaps.append(f"pmda_poll_failures={poll_consecutive_failures},age={max_snapshot_age_poll_sec:.0f}s")
        obs_rung = 2
    elif poll_consecutive_failures > 0:
        obs_gaps.append(f"pmda_poll_failures={poll_consecutive_failures}")
        obs_rung = max(obs_rung, 1)
    if indom_truncated:
        obs_gaps.append("pmda_indom_truncated")
        obs_rung = max(obs_rung, 1)
    if host_perf_shed:
        obs_gaps.append("vcenter_host_perf_shed_active")
        obs_rung = max(obs_rung, 1)
    lens6 = _LENS_RUNGS["observability"][obs_rung]

    return SixLensPosture(
        evaluated_at=ts,
        lens1_impact=lens1,
        lens2_software=lens2,
        lens3_patch=lens3,
        lens4_config=lens4,
        lens5_security=lens5,
        lens6_observability=lens6,
        days_to_eos=min_days_eos,
        reboot_pending=False,
        kev_count=len(matched_kevs),
        kev_ids=tuple(matched_kevs),
        patch_latency_days=0.0 if lens3 == "Patched" else 30.0,
        failed_controls=tuple(failed_controls),
        config_amplifiers=tuple(amplifiers),
        observability_gaps=tuple(obs_gaps),
        vmware_ha_deficit=int(ha_failover_deficit),
        vmware_cert_expiry_days=cert_expiry_days,
        vmware_active_alarms_red=int(active_alarms_red),
        vmware_ssh_enabled_count=ssh_count,
        vmware_lockdown_disabled_count=lockdown_off_count,
    )


def flatten_posture_for_pmdajson(posture: SixLensPosture) -> Dict[str, Any]:
    """Emit flat primitives matching pmhost.pmdajson_posture.v1 plus additive VMware fields (<= 2 KB)."""
    return {
        "schema": "pmhost.pmdajson_posture.v1",
        "evaluated_at": int(posture.evaluated_at),
        "lens2_software_rung": _state_to_rung("software", posture.lens2_software),
        "lens2_software_state": posture.lens2_software,
        "lens3_patch_rung": _state_to_rung("patch", posture.lens3_patch),
        "lens3_patch_state": posture.lens3_patch,
        "lens4_config_rung": _state_to_rung("config", posture.lens4_config),
        "lens4_config_state": posture.lens4_config,
        "lens5_security_rung": _state_to_rung("security", posture.lens5_security),
        "lens5_security_state": posture.lens5_security,
        "lens6_observability_rung": _state_to_rung("observability", posture.lens6_observability),
        "lens6_observability_state": posture.lens6_observability,
        "days_to_eos": int(posture.days_to_eos) if posture.days_to_eos is not None else 365,
        "reboot_pending": 1 if posture.reboot_pending else 0,
        "kev_count": int(posture.kev_count),
        "patch_latency_days": round(float(posture.patch_latency_days or 0.0), 1),
        "failed_controls_count": len(posture.failed_controls),
        "vmware_ha_deficit": int(posture.vmware_ha_deficit),
        "vmware_cert_expiry_days": int(posture.vmware_cert_expiry_days)
        if posture.vmware_cert_expiry_days is not None
        else 365,
        "vmware_active_alarms_red": int(posture.vmware_active_alarms_red),
        "vmware_ssh_enabled_count": int(posture.vmware_ssh_enabled_count),
        "vmware_lockdown_disabled_count": int(posture.vmware_lockdown_disabled_count),
    }


def write_posture_json_atomic(posture: SixLensPosture, target_path: str | os.PathLike[str]) -> Path:
    """Write Plane C posture JSON atomically using O_CREAT|O_EXCL temp file, symlink refusal, and os.replace."""
    dest = Path(target_path)
    if dest.is_symlink():
        raise ValueError(f"Refusing to write posture export through symlink: {dest}")
    parent = dest.parent
    parent.mkdir(parents=True, exist_ok=True)

    payload_obj = flatten_posture_for_pmdajson(posture)
    payload = (json.dumps(payload_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > MAX_POSTURE_BYTES:
        raise ValueError(f"Plane C posture payload exceeds {MAX_POSTURE_BYTES} bytes ({len(payload)} bytes)")

    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=".pmhost_posture_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(3):
            try:
                os.replace(tmp_path, dest)
                break
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.05)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return dest
