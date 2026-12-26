"""Hardened multi-scope HTTP server for pmesx (/esx), pmvmcluster (/cluster), and pmvmfleet (/fleet)."""

from __future__ import annotations

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, Optional
from urllib.parse import parse_qs, urlparse

from .collectors import VmwareTelemetryHub
from .metrics_catalog import VMWARE_METRIC_CATALOG, format_openmetrics_plane_a
from .pmapi_pool import VmwareTargetAllowlist

_UI_DIR = Path(__file__).resolve().parent / "ui"
_HTML_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'"
)

LOOPBACK_HOSTS: FrozenSet[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_WILDCARD_BINDS = frozenset({"", "0.0.0.0", "::"})
_SENSITIVE_KEYS = frozenset(
    {
        "host",
        "esxi_host",
        "parent_host",
        "vm_name",
        "entity_id",
        "datastore",
        "datastore_id",
        "kev_ids",
        "edge_id",
        "nsx_edge",
        "nsx_tn_id",
    }
)
_SENSITIVE_ATTR_PREFIXES = ("esxi_host=", "datastore_id=", "nsx_edge=", "nsx_tn_id=", "edge_id=")


def _redact_attribute_expr(expr: str) -> str:
    parts = [p.strip() for p in str(expr).split(" AND ")]
    out = []
    for p in parts:
        if any(p.startswith(pref) for pref in _SENSITIVE_ATTR_PREFIXES):
            k = p.split("=", 1)[0]
            out.append(f"{k}=[REDACTED]")
        else:
            out.append(p)
    return " AND ".join(out)


def allowed_hosts(bind_host: str, extra: Iterable[str] = ()) -> FrozenSet[str]:
    names = set(LOOPBACK_HOSTS) | {h.strip().lower().strip("[]") for h in extra if h.strip()}
    if bind_host not in _WILDCARD_BINDS:
        names.add(bind_host.lower().strip("[]"))
    return frozenset(names)


def host_header_name(value: str) -> str:
    value = value.strip().lower()
    if value.startswith("["):
        return value[1 : value.find("]")] if "]" in value else value
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def verify_rbac_token(provided: Optional[str], expected: Optional[str]) -> bool:
    if not expected:
        return False
    prov = (provided or "").strip()
    if prov.lower().startswith("bearer "):
        prov = prov[7:].strip()
    if not prov:
        return False
    return hmac.compare_digest(prov.encode("utf-8"), expected.strip().encode("utf-8"))


def redact_for_wallboard(obj: Any) -> Any:
    """Strip hostnames, VM names, datastores, NSX edge IDs, and KEV-to-host mappings for Wallboard safe mode."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if k in _SENSITIVE_KEYS:
                out[k] = "[REDACTED]" if not isinstance(v, list) else []
            elif k == "attribute" and isinstance(v, str):
                out[k] = _redact_attribute_expr(v)
            elif k == "attribution" and isinstance(v, dict):
                red_attr = redact_for_wallboard(v)
                if red_attr.get("classification") == "CORRELATED_COHORT_INCIDENT" and red_attr.get("top_factors"):
                    top = red_attr["top_factors"][0]
                    red_attr["summary"] = (
                        f"Correlated Cohort Incident: {top.get('bad_in_slice')}/{red_attr.get('bad_count')} "
                        f"breaching entities ({top.get('breach_coverage_pct')}% coverage) share [{top.get('attribute')}]."
                    )
                out[k] = red_attr
            elif k == "edges" and isinstance(v, list):
                out[k] = [
                    {
                        "edge_id": f"edge-{idx + 1}",
                        "cpu_max_core_pct": e.get("cpu_max_core_pct"),
                        "cpu_avg_core_pct": e.get("cpu_avg_core_pct"),
                        "mem_used_pct": e.get("mem_used_pct"),
                    }
                    for idx, e in enumerate(v)
                    if isinstance(e, dict)
                ]
            elif k == "hosts" and isinstance(v, list):
                out[k] = [
                    {
                        "esxi_host": f"host-{idx + 1}",
                        "dark_bucket": h.get("dark_bucket"),
                        "verdict_state": h.get("verdict_state"),
                        "cpu_psi": h.get("cpu_psi"),
                        "storage_gavg_ms": h.get("storage_gavg_ms"),
                    }
                    for idx, h in enumerate(v)
                    if isinstance(h, dict)
                ]
            else:
                out[k] = redact_for_wallboard(v)
        return out
    if isinstance(obj, list):
        return [redact_for_wallboard(x) for x in obj]
    return obj


class PmvmwareHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    hub: VmwareTelemetryHub
    allowlist: VmwareTargetAllowlist
    allowed_host_headers: FrozenSet[str]
    default_scope: str
    wallboard_default: bool
    rbac_token: Optional[str]


class PmvmwareRequestHandler(BaseHTTPRequestHandler):
    server: PmvmwareHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", _HTML_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Dict[str, Any], *, wallboard: bool = False) -> None:
        data = redact_for_wallboard(payload) if wallboard else payload
        body = json.dumps(data, sort_keys=True).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _is_wallboard(self, qs: Dict[str, list[str]]) -> bool:
        mode = (qs.get("mode", [""])[0] or "").strip().lower()
        forced = self.server.wallboard_default or os.environ.get("PMVMWARE_WALLBOARD") == "1"
        if mode == "wallboard":
            return True
        if forced:
            token_hdr = self.headers.get("Authorization") or self.headers.get("X-PMVMWARE-Token")
            if verify_rbac_token(token_hdr, self.server.rbac_token):
                return False
            return True
        return False

    def _check_host_header(self) -> bool:
        hdr = self.headers.get("Host") or ""
        if not hdr:
            self._send_json(403, {"error": "missing_host_header"})
            return False
        if host_header_name(hdr) not in self.server.allowed_host_headers:
            self._send_json(403, {"error": "forbidden_host_header"})
            return False
        return True

    def _check_target_allowlist(self, target: Optional[str]) -> bool:
        if not target:
            return True
        try:
            self.server.allowlist.check(target)
            return True
        except (PermissionError, ValueError) as exc:
            self._send_json(403, {"error": "target_not_allowlisted", "detail": str(exc)})
            return False

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host_header():
            return

        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        wallboard = self._is_wallboard(qs)
        window = qs.get("window", ["15m"])[0]

        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        if path == "/":
            self.send_response(302)
            self.send_header("Location", f"/{self.server.default_scope}")
            self.end_headers()
            return

        if path in ("/esx", "/cluster", "/fleet"):
            html_bytes = (_UI_DIR / "index.html").read_bytes()
            self._send_bytes(200, "text/html; charset=utf-8", html_bytes)
            return

        if path == "/static/app.js":
            self._send_bytes(200, "application/javascript; charset=utf-8", (_UI_DIR / "app.js").read_bytes())
            return

        if path == "/static/styles.css":
            self._send_bytes(200, "text/css; charset=utf-8", (_UI_DIR / "styles.css").read_bytes())
            return

        if path == "/metrics":
            req_scope = (qs.get("scope", [self.server.default_scope])[0] or self.server.default_scope).strip().lower()
            if req_scope not in ("esx", "cluster", "fleet"):
                self._send_json(400, {"error": "invalid_scope"})
                return
            if req_scope == "esx":
                host = qs.get("host", [None])[0]
                if not self._check_target_allowlist(host):
                    return
                snap = self.server.hub.get_esx_snapshot(host=host, window=window)
            elif req_scope == "cluster":
                cluster = qs.get("cluster", [None])[0]
                if not self._check_target_allowlist(cluster):
                    return
                snap = self.server.hub.get_cluster_snapshot(cluster_id=cluster, window=window)
            else:
                snap = self.server.hub.get_fleet_summary(window=window)
            export_snap = redact_for_wallboard(snap) if wallboard else snap
            text = format_openmetrics_plane_a(export_snap, scope=req_scope)
            self._send_bytes(200, "text/plain; version=0.0.4; charset=utf-8", text.encode("utf-8"))
            return

        if path == "/api/esx/snapshot":
            host = qs.get("host", [None])[0]
            if not self._check_target_allowlist(host):
                return
            snap = self.server.hub.get_esx_snapshot(host=host, window=window)
            self._send_json(200, snap, wallboard=wallboard)
            return

        if path == "/api/cluster/snapshot":
            cluster = qs.get("cluster", [None])[0]
            if not self._check_target_allowlist(cluster):
                return
            snap = self.server.hub.get_cluster_snapshot(cluster_id=cluster, window=window)
            self._send_json(200, snap, wallboard=wallboard)
            return

        if path == "/api/fleet/summary":
            filter_dims = ("vcenter_id", "cluster_id", "hardware_sku", "esxi_build", "nsx_edge", "site")
            filters = {d: qs[d][0] for d in filter_dims if d in qs and qs[d][0]}
            snap = self.server.hub.get_fleet_summary(window=window, filters=filters or None)
            self._send_json(200, snap, wallboard=wallboard)
            return

        if path == "/api/vmware/culprits":
            scope = qs.get("scope", [self.server.default_scope])[0]
            target = qs.get("target", [None])[0]
            k = int(qs.get("k", ["25"])[0])
            snap = self.server.hub.get_culprits(scope=scope, target=target, k=k)
            self._send_json(200, snap, wallboard=wallboard)
            return

        if path == "/api/vmware/posture":
            self._send_json(200, self.server.hub.get_posture(), wallboard=wallboard)
            return

        if path == "/api/vmware/drilldown":
            host = qs.get("host", [""])[0]
            if not host or not self._check_target_allowlist(host):
                if not host:
                    self._send_json(400, {"error": "missing_host_param"})
                return
            snap = self.server.hub.drilldown_host(host)
            self._send_json(200, snap, wallboard=wallboard)
            return

        if path == "/api/vmware/catalog":
            self._send_json(200, {"schema": "pmvmware.catalog.v1", "metrics": VMWARE_METRIC_CATALOG})
            return

        self._send_json(404, {"error": "not_found", "path": path})


def build_server(
    *,
    bind: str = "127.0.0.1",
    port: int = 8783,
    hub: VmwareTelemetryHub,
    allowlist: VmwareTargetAllowlist,
    default_scope: str = "fleet",
    wallboard: bool = False,
    rbac_token: Optional[str] = None,
    extra_host_headers: Iterable[str] = (),
) -> PmvmwareHTTPServer:
    srv = PmvmwareHTTPServer((bind, int(port)), PmvmwareRequestHandler)
    srv.hub = hub
    srv.allowlist = allowlist
    srv.allowed_host_headers = allowed_hosts(bind, extra_host_headers)
    srv.default_scope = default_scope
    srv.wallboard_default = wallboard
    srv.rbac_token = rbac_token or os.environ.get("PMVMWARE_RBAC_TOKEN")
    return srv
