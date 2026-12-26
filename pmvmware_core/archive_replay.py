"""Fail-closed offline JSONL 20-second archive replay for pmvmware."""

from __future__ import annotations

import copy
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Set

MAX_ARCHIVE_BYTES = 16 * 1024 * 1024  # 16 MiB hard cap
MAX_ARCHIVE_TICKS = 4320  # 24 hours at 20-second ticks
_SAFE_LITERAL_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")


def _is_reparse_or_symlink(path: Path) -> bool:
    """Detect POSIX symlinks as well as Windows symlinks and NTFS junctions."""
    if path.is_symlink():
        return True
    try:
        lst = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(lst.st_mode):
        return True
    if getattr(lst, "st_reparse_tag", 0) != 0:
        return True
    return False


def validate_archive_path(archive_file: Path, allow_archive_dir: Path) -> Path:
    """Resolve and validate archive_file strictly within allow_archive_dir; refuse symlinks & traversal."""
    if allow_archive_dir is None:
        raise ValueError("--allow-archive-dir is mandatory when using --archive-file")

    allow_dir_path = Path(allow_archive_dir)
    if allow_dir_path.drive and not allow_dir_path.root:
        raise ValueError(f"Drive-relative path not permitted for --allow-archive-dir: {allow_dir_path}")
    if _is_reparse_or_symlink(allow_dir_path):
        raise PermissionError("Archive allowlist directory must not be a symlink or junction")
    if not allow_dir_path.exists() or not allow_dir_path.is_dir():
        raise ValueError(f"Archive allowlist directory does not exist or is not a directory: {allow_dir_path}")

    base = allow_dir_path.resolve(strict=True)

    raw_file = Path(archive_file)
    if raw_file.drive and not raw_file.root:
        raise ValueError(f"Drive-relative path not permitted for --archive-file: {archive_file}")
    if not raw_file.is_absolute():
        raw_file = Path.cwd() / raw_file

    # Check lexical candidate and parent chain for symlinks/junctions before resolving
    if _is_reparse_or_symlink(raw_file):
        raise PermissionError(f"Refusing symlink/junction archive file: {archive_file}")

    cur_check = raw_file.parent
    while True:
        if _is_reparse_or_symlink(cur_check):
            raise PermissionError(f"Refusing archive path traversing symlink/junction directory: {cur_check}")
        if cur_check == cur_check.parent:
            break
        cur_check = cur_check.parent

    if not raw_file.exists():
        raise FileNotFoundError(f"Archive file does not exist: {archive_file}")

    resolved = raw_file.resolve(strict=True)
    if not resolved.is_relative_to(base):
        raise PermissionError(f"Archive file {resolved} escapes --allow-archive-dir {base}")

    # Walk resolved components relative to base to guarantee zero symlink/junction segments
    walk = base
    for part in resolved.relative_to(base).parts:
        walk = walk / part
        if _is_reparse_or_symlink(walk):
            raise PermissionError(f"Refusing symlink/junction component in archive path: {walk}")

    return resolved


def load_jsonl_archive(
    archive_file: Path,
    allow_archive_dir: Path,
    *,
    max_bytes: int = MAX_ARCHIVE_BYTES,
    max_ticks: int = MAX_ARCHIVE_TICKS,
) -> List[Dict[str, Any]]:
    """Load and validate a bounded JSONL replay archive using O_NOFOLLOW/O_BINARY + lstat/fstat identity check."""
    resolved = validate_archive_path(archive_file, allow_archive_dir)
    if max_bytes <= 0 or max_bytes > MAX_ARCHIVE_BYTES:
        raise ValueError(f"max_bytes must be within 1..{MAX_ARCHIVE_BYTES}")

    pre_lstat = os.lstat(resolved)
    if not stat.S_ISREG(pre_lstat.st_mode) or getattr(pre_lstat, "st_reparse_tag", 0) != 0:
        raise PermissionError(f"Archive path is not a regular non-reparse file: {resolved}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(resolved), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Archive path is not a regular file: {resolved}")
        if (st.st_dev, st.st_ino) != (pre_lstat.st_dev, pre_lstat.st_ino):
            raise PermissionError(f"Archive file changed during open (TOCTOU detected): {resolved}")
        if st.st_size > max_bytes:
            raise ValueError(f"Archive file exceeds {max_bytes} byte limit ({st.st_size} bytes)")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw_bytes = fh.read(max_bytes + 1)
    finally:
        os.close(fd)

    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Archive file exceeded {max_bytes} byte limit during read")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Archive file is not valid UTF-8: {exc.reason}") from exc

    ticks: List[Dict[str, Any]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if len(ticks) >= max_ticks:
            raise ValueError(f"Archive exceeds maximum of {max_ticks} 20-second ticks")
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"Invalid or excessively nested JSON at line {line_no}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Archive line {line_no} must be a JSON object")
        if "bucket_ts" not in obj or not isinstance(obj["bucket_ts"], (int, float)):
            raise ValueError(f"Archive line {line_no} missing numeric 'bucket_ts'")
        ticks.append(obj)

    if not ticks:
        raise ValueError("Archive file contains zero ticks")
    return ticks


class ArchiveVmwareSource:
    """Deterministic 20-second replay source backed by a validated JSONL archive."""

    def __init__(
        self,
        archive_file: Path,
        allow_archive_dir: Path,
        *,
        tick_seconds: int = 20,
        max_bytes: int = MAX_ARCHIVE_BYTES,
    ) -> None:
        self.archive_path = validate_archive_path(archive_file, allow_archive_dir)
        self.tick_seconds = max(1, int(tick_seconds))
        self._ticks = load_jsonl_archive(archive_file, allow_archive_dir, max_bytes=max_bytes)
        self._index = 0
        self._pass = 0
        first_ts = int(self._ticks[0]["bucket_ts"])
        last_ts = int(self._ticks[-1]["bucket_ts"])
        self._span_sec = max(self.tick_seconds, (last_ts - first_ts) + self.tick_seconds)

    @property
    def tick_count(self) -> int:
        return len(self._ticks)

    @property
    def seed_ticks(self) -> int:
        return min(4, len(self._ticks))

    def discovered_targets(self) -> List[str]:
        """Return validated literal host FQDNs and cluster IDs (refuses any glob/wildcard chars)."""
        targets: Set[str] = set()
        for frame in self._ticks:
            for h in frame.get("hosts") or ():
                if isinstance(h, dict) and isinstance(h.get("esxi_host"), str):
                    cand = h["esxi_host"].strip()
                    if _SAFE_LITERAL_TARGET_RE.match(cand):
                        targets.add(cand)
            for c in frame.get("clusters") or ():
                if isinstance(c, dict) and isinstance(c.get("cluster_id"), str):
                    cand = c["cluster_id"].strip()
                    if _SAFE_LITERAL_TARGET_RE.match(cand):
                        targets.add(cand)
        return sorted(targets)

    def next_tick(self) -> Dict[str, Any]:
        frame = copy.deepcopy(self._ticks[self._index])
        if self._pass > 0:
            frame["bucket_ts"] = int(frame["bucket_ts"]) + self._pass * self._span_sec
        self._index += 1
        if self._index >= len(self._ticks):
            self._index = 0
            self._pass += 1
        return frame
