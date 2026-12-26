"""Fail-closed allowlist and bounded LRU PMAPI context pool for dynamic ?host= queries."""

from __future__ import annotations

import fnmatch
import json
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .pmapi_client import DEFAULT_PMPROXY_URL, PmapiClient, validate_hostspec

MAX_ALLOWLIST_INVENTORY_BYTES = 1024 * 1024  # 1 MiB cap


def _normalize_target_key(hostspec: str) -> str:
    return validate_hostspec(hostspec).lower()


class VmwareTargetAllowlist:
    """Fail-closed allowlist for dynamic ?host= and ?cluster= PMAPI queries."""

    def __init__(
        self,
        patterns: Sequence[str] = (),
        *,
        default_host: Optional[str] = None,
        allow_wildcard: bool = False,
        target_tags: Optional[Dict[str, Dict[str, str]]] = None,
    ) -> None:
        self._exact: set[str] = set()
        self._globs: List[str] = []
        self._target_tags: Dict[str, Dict[str, str]] = {}
        if target_tags:
            for k, v in target_tags.items():
                self._target_tags[k.lower()] = dict(v)

        if default_host:
            self._exact.add(_normalize_target_key(default_host))

        for raw in patterns:
            pat = (raw or "").strip().lower()
            if not pat:
                continue
            if any(ch in pat for ch in ("*", "?", "[")):
                if not allow_wildcard and pat.replace("*", "").replace(":", "").strip() == "":
                    raise ValueError(f"Refusing bare wildcard allowlist pattern: {raw!r}")
                if any(c in pat for c in (" ", "\t", "\r", "\n", "/", "\\", "@", ";", "#")):
                    raise ValueError(f"Disallowed characters in allowlist glob: {raw!r}")
                if pat not in self._globs:
                    self._globs.append(pat)
            else:
                self._exact.add(_normalize_target_key(pat))

    @classmethod
    def from_inventory_file(
        cls,
        path: Path,
        *,
        extra_patterns: Sequence[str] = (),
        default_host: Optional[str] = None,
    ) -> "VmwareTargetAllowlist":
        """Load allowlisted pmcd targets and flat tags from a <= 1 MiB pmfleet.inventory.v1 JSON file."""
        with Path(path).open("rb") as fh:
            raw = fh.read(MAX_ALLOWLIST_INVENTORY_BYTES + 1)
        if len(raw) > MAX_ALLOWLIST_INVENTORY_BYTES:
            raise ValueError(f"Inventory file exceeds {MAX_ALLOWLIST_INVENTORY_BYTES} bytes")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
            raise ValueError("Inventory JSON must be an object with a 'targets' list")

        extracted: List[str] = list(extra_patterns)
        tags_by_host: Dict[str, Dict[str, str]] = {}

        def _walk(entries: Sequence[Any], inherited: Dict[str, str], depth: int = 0) -> None:
            if depth > 4:
                return
            for item in entries:
                if not isinstance(item, dict):
                    continue
                merged = dict(inherited)
                item_tags = item.get("tags")
                if isinstance(item_tags, dict):
                    for tk, tv in item_tags.items():
                        if tv is not None:
                            merged[str(tk)] = str(tv)
                role = item.get("role")
                if role:
                    merged.setdefault("role", str(role))
                hs = str(item.get("pmcd_host") or "").strip()
                if hs:
                    extracted.append(hs)
                    tags_by_host[hs.lower()] = dict(merged)
                    # Also index bare hostname without :port for cross-layer tag lookup
                    bare = hs.rsplit(":", 1)[0].lower() if ":" in hs and not hs.endswith("]") else hs.lower()
                    tags_by_host.setdefault(bare, dict(merged))
                children = item.get("children")
                if isinstance(children, list):
                    _walk(children, merged, depth + 1)

        _walk(data["targets"], {})
        return cls(extracted, default_host=default_host, target_tags=tags_by_host)

    def is_allowed(self, hostspec: str) -> bool:
        try:
            key = _normalize_target_key(hostspec)
        except ValueError:
            return False
        if key in self._exact:
            return True
        return any(fnmatch.fnmatchcase(key, pat) for pat in self._globs)

    def check(self, hostspec: str) -> str:
        canonical = validate_hostspec(hostspec)
        if not self.is_allowed(canonical):
            raise PermissionError(f"Target hostspec {hostspec!r} is not in allowlist")
        return canonical

    def tags_for(self, host_or_key: str) -> Dict[str, str]:
        k = (host_or_key or "").strip().lower()
        if k in self._target_tags:
            return dict(self._target_tags[k])
        bare = k.rsplit(":", 1)[0] if ":" in k and not k.endswith("]") else k
        return dict(self._target_tags.get(bare, {}))

    @property
    def all_tags(self) -> Dict[str, Dict[str, str]]:
        return {k: dict(v) for k, v in self._target_tags.items()}

    @property
    def exact_targets(self) -> Tuple[str, ...]:
        return tuple(sorted(self._exact))


class BoundedPmapiPool:
    """Thread-safe bounded LRU pool of PmapiClient instances with deterministic teardown."""

    def __init__(
        self,
        allowlist: VmwareTargetAllowlist,
        *,
        pmproxy_url: str = DEFAULT_PMPROXY_URL,
        max_contexts: int = 32,
        idle_ttl_sec: float = 300.0,
        client_factory: Optional[Callable[[str], PmapiClient]] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._allowlist = allowlist
        self._pmproxy_url = pmproxy_url
        self._max_contexts = max(1, int(max_contexts))
        self._idle_ttl_sec = max(1.0, float(idle_ttl_sec))
        self._client_factory = client_factory or (
            lambda hs: PmapiClient(pmproxy_url=self._pmproxy_url, hostspec=hs)
        )
        self._clock = clock
        self._pool_lock = threading.Lock()
        self._target_locks: Dict[str, threading.Lock] = {}
        self._entries: "OrderedDict[str, Tuple[PmapiClient, float]]" = OrderedDict()

    def _lock_for(self, key: str) -> threading.Lock:
        with self._pool_lock:
            lk = self._target_locks.get(key)
            if lk is None:
                lk = threading.Lock()
                self._target_locks[key] = lk
            return lk

    def acquire(self, hostspec: str) -> PmapiClient:
        canonical = self._allowlist.check(hostspec)
        key = canonical.lower()
        now = self._clock()
        evicted: List[PmapiClient] = []

        with self._lock_for(key):
            # Phase 1: check cache and purge expired entries under _pool_lock
            result: Optional[PmapiClient] = None
            with self._pool_lock:
                for ek in list(self._entries.keys()):
                    client, last_used = self._entries[ek]
                    if ek != key and (now - last_used) > self._idle_ttl_sec:
                        self._entries.pop(ek)
                        evicted.append(client)

                existing = self._entries.get(key)
                if existing is not None:
                    client, _ = existing
                    self._entries[key] = (client, now)
                    self._entries.move_to_end(key)
                    result = client

            # Phase 2: construct client OUTSIDE _pool_lock so blocking socket I/O never stalls other targets
            if result is None:
                created = self._client_factory(canonical)
                with self._pool_lock:
                    self._entries[key] = (created, self._clock())
                    self._entries.move_to_end(key)
                    while len(self._entries) > self._max_contexts:
                        _, (old_client, _) = self._entries.popitem(last=False)
                        evicted.append(old_client)
                result = created

        for old_client in evicted:
            old_client.close()
        return result

    def stats(self) -> Dict[str, int]:
        with self._pool_lock:
            return {
                "active_contexts": len(self._entries),
                "max_contexts": self._max_contexts,
            }

    def close_all(self) -> None:
        with self._pool_lock:
            clients = [client for client, _ in self._entries.values()]
            self._entries.clear()
        for client in clients:
            client.close()
