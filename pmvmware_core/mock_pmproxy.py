"""Standalone mock PCP pmproxy PMAPI simulator (428/429/430) with live fault-injection API.

Runs on 127.0.0.1:44323 by default so it never conflicts with a real local pmproxy (:44322).
Point pmvmware directly at it via:
    python -m pmvmware_core --serve fleet --port 8783 \
        --pmproxy-url http://127.0.0.1:44323 \
        --inventory-file fixtures/sim_inventory.json
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlparse

from .pmapi_client import validate_hostspec
from .sim_estate import ENTERPRISE_SCENARIOS, EnterpriseEstateSimulator
from .web_server import allowed_hosts, host_header_name

DEFAULT_SIM_BIND = "127.0.0.1"
DEFAULT_SIM_PORT = 44323
MAX_SIM_CONTEXTS = 256
MAX_CONTROL_BODY_BYTES = 64 * 1024


class _ContextRegistry:
    """Bounded LRU mapping of PMAPI context IDs -> validated hostspecs."""

    def __init__(self, max_contexts: int = MAX_SIM_CONTEXTS) -> None:
        self._lock = threading.Lock()
        self._max = max(1, int(max_contexts))
        self._next_id = 1001
        self._entries: "OrderedDict[int, Tuple[str, float]]" = OrderedDict()

    def create(self, hostspec: str) -> int:
        canonical = validate_hostspec(hostspec)
        key = canonical.lower()
        now = time.monotonic()
        with self._lock:
            # Reuse existing context ID for the same hostspec so repeated opens cannot thrash LRU
            for existing_id, (existing_hs, _) in self._entries.items():
                if existing_hs.lower() == key:
                    self._entries[existing_id] = (existing_hs, now)
                    self._entries.move_to_end(existing_id)
                    return existing_id
            ctx_id = self._next_id
            self._next_id += 1
            self._entries[ctx_id] = (canonical, now)
            self._entries.move_to_end(ctx_id)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)
            return ctx_id

    def lookup(self, ctx_id: int) -> Optional[str]:
        with self._lock:
            row = self._entries.get(ctx_id)
            if row is None:
                return None
            hostspec, _ = row
            self._entries[ctx_id] = (hostspec, time.monotonic())
            self._entries.move_to_end(ctx_id)
            return hostspec


class MockPmproxyServer:
    """Lifecycle wrapper combining ThreadingHTTPServer, EnterpriseEstateSimulator, and optional ticker."""

    def __init__(
        self,
        *,
        bind: str = DEFAULT_SIM_BIND,
        port: int = DEFAULT_SIM_PORT,
        scenario: str = "nominal",
        seed: int = 2026,
        tick_seconds: int = 20,
        manual_tick: bool = False,
    ) -> None:
        self.simulator = EnterpriseEstateSimulator(
            scenario=scenario,
            seed=seed,
            tick_seconds=tick_seconds,
        )
        self.contexts = _ContextRegistry()
        self._manual_tick = bool(manual_tick)
        self._stop_event = threading.Event()
        self._ticker_thread: Optional[threading.Thread] = None
        self.httpd = build_mock_pmproxy_server(
            bind=bind,
            port=port,
            simulator=self.simulator,
            contexts=self.contexts,
        )
        self.bind = bind
        self.port = int(self.httpd.server_address[1])

    def start_ticker(self) -> None:
        if self._manual_tick:
            return
        if self._ticker_thread is not None and self._ticker_thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.wait(timeout=self.simulator.tick_seconds):
                try:
                    self.simulator.next_tick()
                except Exception:
                    pass

        self._ticker_thread = threading.Thread(target=_loop, name="pmvmware-sim-ticker", daemon=True)
        self._ticker_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._ticker_thread is not None:
            self._ticker_thread.join(timeout=2.0)
            self._ticker_thread = None
        self.httpd.shutdown()
        self.httpd.server_close()


def build_mock_pmproxy_server(
    *,
    bind: str,
    port: int,
    simulator: EnterpriseEstateSimulator,
    contexts: Optional[_ContextRegistry] = None,
    extra_allowed_hosts: Sequence[str] = (),
) -> ThreadingHTTPServer:
    ctx_reg = contexts or _ContextRegistry()
    valid_hosts = allowed_hosts(bind, extra=extra_allowed_hosts)

    class _SimHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 5.0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, payload: Any, status: int = 200) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _check_host(self) -> bool:
            hdr = self.headers.get("Host") or ""
            if host_header_name(hdr) not in valid_hosts:
                self._send_json({"error": "invalid_host_header"}, status=403)
                return False
            return True

        def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return {}, None
            try:
                length = int(raw_len)
            except ValueError:
                return None, "invalid Content-Length"
            if length < 0 or length > MAX_CONTROL_BODY_BYTES:
                return None, f"body exceeds {MAX_CONTROL_BODY_BYTES} bytes"
            if length == 0:
                return {}, None
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, f"invalid JSON: {exc}"
            if not isinstance(parsed, dict):
                return None, "request body must be a JSON object"
            return parsed, None

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if path == "/pmapi/context":
                hostspec = (qs.get("hostspec") or qs.get("hostname") or [""])[0]
                try:
                    canonical = validate_hostspec(hostspec)
                except ValueError as exc:
                    self._send_json({"message": str(exc)}, status=400)
                    return
                if not simulator.is_known_hostspec(canonical):
                    self._send_json({"message": f"unknown simulated hostspec: {canonical}"}, status=404)
                    return
                ctx_id = ctx_reg.create(canonical)
                self._send_json(
                    {
                        "context": ctx_id,
                        "hostspec": hostspec,
                        "labels": {"simulated": True, "suite": "pmvmware"},
                    }
                )
                return

            if path == "/pmapi/fetch":
                ctx_raw = (qs.get("context") or [""])[0]
                names_raw = (qs.get("names") or [""])[0]
                try:
                    ctx_id = int(ctx_raw)
                except ValueError:
                    self._send_json({"message": "missing or invalid context"}, status=400)
                    return
                hostspec = ctx_reg.lookup(ctx_id)
                if hostspec is None:
                    self._send_json({"message": f"unknown or expired context {ctx_id}"}, status=404)
                    return
                names = [n.strip() for n in names_raw.split(",") if n.strip()]
                status_code, payload = simulator.pmapi_metrics_for_hostspec(hostspec, names)
                self._send_json(payload, status=status_code)
                return

            if path in ("/", "/sim/status"):
                self._send_json(simulator.status())
                return

            if path == "/sim/inventory":
                self._send_json(simulator.build_inventory_manifest())
                return

            self._send_json({"error": "not_found", "path": path}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            body, err = self._read_json_body()
            if err is not None or body is None:
                self._send_json({"error": err or "invalid_body"}, status=400)
                return

            try:
                if path == "/sim/fault":
                    fault = str(body.get("fault") or "").strip()
                    target = body.get("target")
                    duration = body.get("duration_ticks")
                    sku = body.get("sku")
                    res = simulator.inject_fault(
                        fault,
                        target=str(target) if target is not None else None,
                        duration_ticks=int(duration) if duration is not None else None,
                        sku=str(sku) if sku is not None else None,
                    )
                    self._send_json(res)
                    return

                if path == "/sim/fault/clear":
                    fault = body.get("fault")
                    res = simulator.clear_fault(str(fault) if fault is not None else None)
                    self._send_json(res)
                    return

                if path == "/sim/scenario":
                    scenario = str(body.get("scenario") or "").strip()
                    res = simulator.set_scenario(scenario)
                    self._send_json(res)
                    return

                if path == "/sim/tick":
                    steps = int(body.get("steps", 1))
                    simulator.next_tick(steps=steps)
                    self._send_json(simulator.status())
                    return

                if path == "/sim/reset":
                    scenario = str(body.get("scenario") or "nominal").strip()
                    res = simulator.reset(scenario=scenario)
                    self._send_json(res)
                    return
            except (ValueError, TypeError) as exc:
                self._send_json({"error": str(exc)}, status=400)
                return

            self._send_json({"error": "not_found", "path": path}, status=404)

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path.startswith("/sim/fault/"):
                fault = path[len("/sim/fault/") :].strip()
                try:
                    res = simulator.clear_fault(fault)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                    return
                self._send_json(res)
                return
            self._send_json({"error": "not_found", "path": path}, status=404)

    class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    return _ReusableThreadingHTTPServer((bind, port), _SimHandler)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pmvmware-sim",
        description="Standalone mock PCP pmproxy PMAPI simulator (428/429/430) with live fault injection.",
    )
    parser.add_argument("--bind", default=DEFAULT_SIM_BIND, help=f"Bind address (default: {DEFAULT_SIM_BIND})")
    parser.add_argument("--port", type=int, default=DEFAULT_SIM_PORT, help=f"Listen port (default: {DEFAULT_SIM_PORT})")
    parser.add_argument("--scenario", choices=ENTERPRISE_SCENARIOS, default="nominal", help="Initial estate scenario")
    parser.add_argument("--seed", type=int, default=2026, help="Deterministic RNG seed (default: 2026)")
    parser.add_argument("--tick-seconds", type=int, default=20, help="Background simulation tick cadence (default: 20)")
    parser.add_argument("--manual-tick", action="store_true", default=False, help="Advance only on POST /sim/tick")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    sim_srv = MockPmproxyServer(
        bind=args.bind,
        port=args.port,
        scenario=args.scenario,
        seed=args.seed,
        tick_seconds=args.tick_seconds,
        manual_tick=args.manual_tick,
    )
    sim_srv.start_ticker()

    def _handle_signal(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    print(
        f"pmvmware-sim (mock pmproxy 428/429/430) listening on http://{args.bind}:{sim_srv.port} "
        f"[scenario={args.scenario}, tick={args.tick_seconds}s]",
        flush=True,
    )
    try:
        sim_srv.httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        sim_srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
