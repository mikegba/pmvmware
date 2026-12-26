"""Zero-dependency HTTP PMAPI client for querying PCP pmproxy (domains 428/429/430)."""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

DEFAULT_PMPROXY_URL = "http://127.0.0.1:44322"
DEFAULT_PMAPI_TIMEOUT_SEC = 3.5

_HOSTSPEC_RE = re.compile(
    r"^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]{0,253}[A-Za-z0-9])?)(?::[0-9]{1,5})?$"
)

# Batched metric lists aligned with NextGenPMDAs domains 428, 429, and 430.
ESXI_METRICS: Tuple[str, ...] = (
    "nextgen_vmware_esxi.esxi.responding",
    "nextgen_vmware_esxi.refresh.age",
    "nextgen_vmware_esxi.refresh.latency",
    "nextgen_vmware_esxi.poll.consecutive_failures",
    "nextgen_vmware_esxi.host.cpu.utilization_pct",
    "nextgen_vmware_esxi.host.cpu.ready_pct",
    "nextgen_vmware_esxi.host.memory.capacity_bytes",
    "nextgen_vmware_esxi.host.memory.consumed_bytes",
    "nextgen_vmware_esxi.host.memory.ballooned_bytes",
    "nextgen_vmware_esxi.host.memory.swapped_bytes",
    "nextgen_vmware_esxi.host.memory.state",
    "nextgen_vmware_esxi.host.ha.fdm_state",
    "nextgen_vmware_esxi.host.vms.indom_truncated",
    "nextgen_vmware_esxi.host.pcpu.utilization_pct",
    "nextgen_vmware_esxi.host.numa.local_mem_percent",
    "nextgen_vmware_esxi.vm.power_state",
    "nextgen_vmware_esxi.vm.vcpus",
    "nextgen_vmware_esxi.vm.cpu.ready_pct",
    "nextgen_vmware_esxi.vm.cpu.costop_pct",
    "nextgen_vmware_esxi.vm.cpu.maxlimited_pct",
    "nextgen_vmware_esxi.vm.memory.ballooned_bytes",
    "nextgen_vmware_esxi.vm.memory.swapin_rate_bps",
    "nextgen_vmware_esxi.vm.storage.read_iops",
    "nextgen_vmware_esxi.vm.storage.write_iops",
    "nextgen_vmware_esxi.vm.net.rx_dropped",
    "nextgen_vmware_esxi.vm.net.tx_dropped",
    "nextgen_vmware_esxi.vm.snapshot.count",
    "nextgen_vmware_esxi.vm.snapshot.oldest_age_seconds",
    "nextgen_vmware_esxi.vm.datastore",
    "nextgen_vmware_esxi.storage.lun.davg_read_ms",
    "nextgen_vmware_esxi.storage.lun.davg_write_ms",
    "nextgen_vmware_esxi.storage.lun.kavg_read_ms",
    "nextgen_vmware_esxi.storage.lun.kavg_write_ms",
    "nextgen_vmware_esxi.storage.lun.qavg_read_ms",
    "nextgen_vmware_esxi.storage.lun.qavg_write_ms",
    "nextgen_vmware_esxi.storage.lun.gavg_read_ms",
    "nextgen_vmware_esxi.storage.lun.gavg_write_ms",
    "nextgen_vmware_esxi.storage.lun.read_iops",
    "nextgen_vmware_esxi.storage.lun.write_iops",
    "nextgen_vmware_esxi.storage.lun.queue_depth",
    "nextgen_vmware_esxi.storage.lun.commands_aborted",
    "nextgen_vmware_esxi.storage.lun.bus_resets",
    "nextgen_vmware_esxi.storage.lun.paths_active",
    "nextgen_vmware_esxi.storage.lun.paths_dead",
    "nextgen_vmware_esxi.storage.datastore.availability_state",
    "nextgen_vmware_esxi.storage.datastore.capacity_bytes",
    "nextgen_vmware_esxi.storage.datastore.free_bytes",
    "nextgen_vmware_esxi.net.nic.rx_bytes_per_sec",
    "nextgen_vmware_esxi.net.nic.tx_bytes_per_sec",
    "nextgen_vmware_esxi.net.nic.dropped_rx",
    "nextgen_vmware_esxi.net.nic.dropped_tx",
    "nextgen_vmware_esxi.net.nic.link_up",
    "nextgen_vmware_esxi.net.nic.link_speed_mbps",
    "nextgen_vmware_esxi.posture.ssh_enabled",
    "nextgen_vmware_esxi.posture.lockdown_mode",
)

VCENTER_METRICS: Tuple[str, ...] = (
    "nextgen_vmware_vcenter.api.responding",
    "nextgen_vmware_vcenter.poll.snapshot_age_sec",
    "nextgen_vmware_vcenter.poll.latency_sec",
    "nextgen_vmware_vcenter.poll.consecutive_failures",
    "nextgen_vmware_vcenter.poll.host_perf_shed",
    "nextgen_vmware_vcenter.inventory.clusters.indom_truncated",
    "nextgen_vmware_vcenter.cluster.hosts.total",
    "nextgen_vmware_vcenter.cluster.hosts.effective",
    "nextgen_vmware_vcenter.cluster.cpu.total_mhz",
    "nextgen_vmware_vcenter.cluster.cpu.usage_mhz",
    "nextgen_vmware_vcenter.cluster.mem.total_bytes",
    "nextgen_vmware_vcenter.cluster.mem.usage_bytes",
    "nextgen_vmware_vcenter.cluster.ha.enabled",
    "nextgen_vmware_vcenter.cluster.ha.failover_deficit",
    "nextgen_vmware_vcenter.cluster.ha.heartbeat_datastores",
    "nextgen_vmware_vcenter.cluster.ha.isolated_hosts",
    "nextgen_vmware_vcenter.cluster.drs.enabled",
    "nextgen_vmware_vcenter.cluster.drs.score_pct",
    "nextgen_vmware_vcenter.cluster.drs.vmotion.active",
    "nextgen_vmware_vcenter.datastore.accessible",
    "nextgen_vmware_vcenter.datastore.capacity_bytes",
    "nextgen_vmware_vcenter.datastore.free_bytes",
    "nextgen_vmware_vcenter.vsan.cluster.enabled",
    "nextgen_vmware_vcenter.vsan.cluster.health_status",
    "nextgen_vmware_vcenter.vsan.cluster.resync.objects",
    "nextgen_vmware_vcenter.vsan.cluster.resync.eta_sec",
    "nextgen_vmware_vcenter.vsan.cluster.dom_client.read_iops",
    "nextgen_vmware_vcenter.vsan.cluster.dom_client.write_iops",
    "nextgen_vmware_vcenter.vsan.cluster.dom_client.read_latency_ms",
    "nextgen_vmware_vcenter.vsan.cluster.dom_client.write_latency_ms",
    "nextgen_vmware_vcenter.vsan.host.congestion.mem",
    "nextgen_vmware_vcenter.vsan.host.congestion.slab",
    "nextgen_vmware_vcenter.vsan.host.congestion.ssd",
    "nextgen_vmware_vcenter.vsan.host.congestion.log",
    "nextgen_vmware_vcenter.vsan.host.congestion.comp",
    "nextgen_vmware_vcenter.host.cpu.usage_percent",
    "nextgen_vmware_vcenter.host.cpu.ready_pct",
    "nextgen_vmware_vcenter.host.cpu.costop_pct",
    "nextgen_vmware_vcenter.host.mem.usage_percent",
    "nextgen_vmware_vcenter.host.connection_state",
    "nextgen_vmware_vcenter.host.maintenance_mode",
    "nextgen_vmware_vcenter.host.ha_fdm_state",
    "nextgen_vmware_vcenter.host.hardware.sku",
    "nextgen_vmware_vcenter.host.build",
    "nextgen_vmware_vcenter.host.cluster",
    "nextgen_vmware_vcenter.posture.cert_expiry_days",
    "nextgen_vmware_vcenter.posture.active_alarms_red",
)

NSX_METRICS: Tuple[str, ...] = (
    "nextgen_vmware_nsx.api.responding",
    "nextgen_vmware_nsx.poll.snapshot_age_sec",
    "nextgen_vmware_nsx.poll.latency_sec",
    "nextgen_vmware_nsx.poll.consecutive_failures",
    "nextgen_vmware_nsx.cluster.control_plane.status",
    "nextgen_vmware_nsx.cluster.control_plane.status_label",
    "nextgen_vmware_nsx.cluster.mgmt.nodes_online",
    "nextgen_vmware_nsx.cluster.ccp.nodes_up",
    "nextgen_vmware_nsx.fabric.transport_nodes.up",
    "nextgen_vmware_nsx.fabric.transport_nodes.degraded",
    "nextgen_vmware_nsx.fabric.transport_nodes.down",
    "nextgen_vmware_nsx.fabric.bfd.tunnels_up",
    "nextgen_vmware_nsx.fabric.bfd.tunnels_down",
    "nextgen_vmware_nsx.transport_node.status_label",
    "nextgen_vmware_nsx.transport_node.pnic_up_count",
    "nextgen_vmware_nsx.transport_node.bfd.sessions_up",
    "nextgen_vmware_nsx.transport_node.bfd.sessions_down",
    "nextgen_vmware_nsx.transport_node.host_fqdn",
    "nextgen_vmware_nsx.transport_node.compute_collection_id",
    "nextgen_vmware_nsx.edge.node.datapath.cpu_max_core_pct",
    "nextgen_vmware_nsx.edge.node.datapath.cpu_avg_core_pct",
    "nextgen_vmware_nsx.edge.node.service_cpu_pct",
    "nextgen_vmware_nsx.edge.node.mem_used_pct",
    "nextgen_vmware_nsx.edge.node.ha_state",
    "nextgen_vmware_nsx.routing.bgp.neighbor.established",
    "nextgen_vmware_nsx.routing.bgp.neighbor.state",
)


def validate_hostspec(hostspec: str) -> str:
    """Validate a PCP pmcd hostspec (`hostname`, `hostname:port`, or `[ipv6]:port`)."""
    cleaned = (hostspec or "").strip()
    if not cleaned or len(cleaned) > 260:
        raise ValueError(f"Invalid hostspec length: {hostspec!r}")
    if any(ch in cleaned for ch in ("/", "\\", "@", "?", "#", " ", "\t", "\r", "\n", ";")):
        raise ValueError(f"Disallowed characters in hostspec: {hostspec!r}")
    if not _HOSTSPEC_RE.match(cleaned):
        raise ValueError(f"Malformed hostspec: {hostspec!r}")
    if ":" in cleaned and not cleaned.endswith("]"):
        port_str = cleaned.rsplit(":", 1)[1]
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of range in hostspec: {hostspec!r}")
    return cleaned


class PmapiClient:
    """Read-only HTTP PMAPI client targeting PCP pmproxy."""

    def __init__(
        self,
        pmproxy_url: str = DEFAULT_PMPROXY_URL,
        *,
        hostspec: str = "127.0.0.1",
        timeout_sec: float = DEFAULT_PMAPI_TIMEOUT_SEC,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        parsed = urllib.parse.urlparse(pmproxy_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid pmproxy URL: {pmproxy_url!r}")
        self.pmproxy_url = pmproxy_url.rstrip("/")
        self.hostspec = validate_hostspec(hostspec)
        self.timeout_sec = max(0.5, float(timeout_sec))
        self.ssl_context = ssl_context
        self._context_id: Optional[int] = None
        self._closed = False

    def _get_json(self, path: str, params: Dict[str, str]) -> Optional[Dict[str, Any]]:
        if self._closed:
            return None
        qs = urllib.parse.urlencode(params)
        url = f"{self.pmproxy_url}{path}?{qs}" if qs else f"{self.pmproxy_url}{path}"
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec, context=self.ssl_context) as resp:
                if resp.status != 200:
                    return None
                raw = resp.read(16 * 1024 * 1024)
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
        except urllib.error.HTTPError as exc:
            exc.close()
            return None
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            return None

    def ensure_context(self) -> Optional[int]:
        if self._context_id is not None:
            return self._context_id
        data = self._get_json(
            "/pmapi/context",
            {"hostspec": self.hostspec, "polltimeout": "60"},
        )
        if data and isinstance(data.get("context"), int):
            self._context_id = int(data["context"])
            return self._context_id
        return None

    def fetch_metrics(self, names: Sequence[str]) -> Dict[str, Optional[Any]]:
        """Fetch metrics in one batch; unknown or unavailable leaves map cleanly to None."""
        result: Dict[str, Optional[Any]] = {n: None for n in names}
        if not names or self._closed:
            return result
        ctx = self.ensure_context()
        if ctx is None:
            return result
        payload = self._get_json(
            "/pmapi/fetch",
            {"context": str(ctx), "names": ",".join(names)},
        )
        if not payload or not isinstance(payload.get("values"), list):
            # Context may have expired on pmproxy; invalidate so next poll re-acquires.
            self._context_id = None
            return result

        for entry in payload["values"]:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "")
            if name not in result:
                continue
            instances = entry.get("instances")
            if not isinstance(instances, list) or not instances:
                result[name] = None
                continue
            if len(instances) == 1 and instances[0].get("instance") is None:
                result[name] = instances[0].get("value")
            else:
                inst_map: Dict[str, Any] = {}
                for row in instances:
                    if not isinstance(row, dict):
                        continue
                    inst_key = str(row.get("name") if row.get("name") is not None else row.get("instance"))
                    inst_map[inst_key] = row.get("value")
                result[name] = inst_map
        return result

    def close(self) -> None:
        self._closed = True
        self._context_id = None
