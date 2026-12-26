"""Canonical data models and flat-tagged cross-layer join schema for pmvmware."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional, Tuple

DARK_HOST_BUCKETS: Tuple[str, ...] = (
    "stale_pmda",
    "maintenance",
    "not_responding",
    "disconnected",
    "lockdown_limited",
    "reporting",
)


@dataclass(frozen=True)
class CanonicalJoinKeys:
    """Flat canonical join keys shared across ESXi, vCenter, NSX, guest VMs, and future Palo Alto."""

    vm_uuid: Optional[str] = None
    esxi_host: Optional[str] = None
    cluster_id: Optional[str] = None
    vcenter_id: Optional[str] = None
    datastore_id: Optional[str] = None
    nsx_tn_id: Optional[str] = None
    firewall_serial: Optional[str] = None

    def to_dict(self) -> Dict[str, Optional[str]]:
        return asdict(self)


@dataclass(frozen=True)
class VmwareEntityRecord:
    """Flat-tagged entity record compatible with CohortBitmapIndex and future pmfleet federation."""

    entity_id: str
    entity_type: str  # 'esxi_host' | 'cluster' | 'datastore' | 'nsx_tn' | 'nsx_edge' | 'firewall'
    keys: CanonicalJoinKeys
    tags: Dict[str, str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": "pmvmware.entity.v1",
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "keys": self.keys.to_dict(),
            "tags": dict(self.tags),
        }

    def all_index_tags(self) -> Dict[str, str]:
        """Flatten non-empty canonical keys and tags for bitmap indexing and G-test attribution."""
        merged: Dict[str, str] = {}
        for k, v in self.keys.to_dict().items():
            if v:
                merged[k] = str(v)
        for k, v in self.tags.items():
            if v:
                merged[k] = str(v)
        return merged


@dataclass(frozen=True)
class IntervalVerdict:
    """Single 20-second watermark evaluation result (`good` | `bad` | `unknown`)."""

    bucket_ts: int
    state: str  # 'good' | 'bad' | 'unknown'
    breach_reasons: Tuple[str, ...]
    proxy_psi: Dict[str, Optional[float]]
    source_flags: Dict[str, str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bucket_ts": self.bucket_ts,
            "state": self.state,
            "breach_reasons": list(self.breach_reasons),
            "proxy_psi": dict(self.proxy_psi),
            "source_flags": dict(self.source_flags),
        }


@dataclass(frozen=True)
class MinuteRollup:
    """UTC minute rollup over up to three 20-second watermark intervals."""

    minute_ts: int
    state: str  # 'good' | 'bad' | 'unknown'
    known_ticks: int
    bad_ticks: int
    unknown_ticks: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DarkHostCounts:
    """Mutually exclusive 6-bucket Dark-Host coverage accounting."""

    stale_pmda: int = 0
    maintenance: int = 0
    not_responding: int = 0
    disconnected: int = 0
    lockdown_limited: int = 0
    reporting: int = 0

    @property
    def total(self) -> int:
        return (
            self.stale_pmda
            + self.maintenance
            + self.not_responding
            + self.disconnected
            + self.lockdown_limited
            + self.reporting
        )

    @property
    def active_denominator(self) -> int:
        """Hosts eligible for SLO evaluation (excludes hosts in planned maintenance)."""
        return self.total - self.maintenance

    def to_dict(self) -> Dict[str, int]:
        return {
            "stale_pmda": self.stale_pmda,
            "maintenance": self.maintenance,
            "not_responding": self.not_responding,
            "disconnected": self.disconnected,
            "lockdown_limited": self.lockdown_limited,
            "reporting": self.reporting,
        }


@dataclass(frozen=True)
class SixLensPosture:
    """Six-Lens health assessment separating Lens 1 (live impact) from Lenses 2-6 (future risk)."""

    evaluated_at: int
    lens1_impact: str  # 'Unimpaired' | 'Degraded' | 'Impaired' | 'Failing'
    lens2_software: str  # 'Current' | 'Lagging' | 'End of life'
    lens3_patch: str  # 'Patched' | 'Exposed' | 'Critically exposed'
    lens4_config: str  # 'Sound' | 'Fragile' | 'Hazardous'
    lens5_security: str  # 'Hardened' | 'Baseline' | 'Weak'
    lens6_observability: str  # 'Diagnosable' | 'Partial' | 'Blind'
    days_to_eos: Optional[int]
    reboot_pending: bool
    kev_count: int
    kev_ids: Tuple[str, ...]
    patch_latency_days: Optional[float]
    failed_controls: Tuple[str, ...]
    config_amplifiers: Tuple[str, ...]
    observability_gaps: Tuple[str, ...]
    vmware_ha_deficit: int = 0
    vmware_cert_expiry_days: Optional[int] = None
    vmware_active_alarms_red: int = 0
    vmware_ssh_enabled_count: int = 0
    vmware_lockdown_disabled_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evaluated_at": self.evaluated_at,
            "lenses": {
                "impact": self.lens1_impact,
                "software": self.lens2_software,
                "patch": self.lens3_patch,
                "config": self.lens4_config,
                "security": self.lens5_security,
                "observability": self.lens6_observability,
            },
            "days_to_eos": self.days_to_eos,
            "reboot_pending": self.reboot_pending,
            "kev_count": self.kev_count,
            "kev_ids": list(self.kev_ids),
            "patch_latency_days": self.patch_latency_days,
            "failed_controls": list(self.failed_controls),
            "config_amplifiers": list(self.config_amplifiers),
            "observability_gaps": list(self.observability_gaps),
            "vmware_ha_deficit": self.vmware_ha_deficit,
            "vmware_cert_expiry_days": self.vmware_cert_expiry_days,
            "vmware_active_alarms_red": self.vmware_active_alarms_red,
            "vmware_ssh_enabled_count": self.vmware_ssh_enabled_count,
            "vmware_lockdown_disabled_count": self.vmware_lockdown_disabled_count,
        }
