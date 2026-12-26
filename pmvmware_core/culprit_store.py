"""Bounded Plane B Top-K culprit store (SQLite WAL ring or in-memory fallback)."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Sequence

_DDL = """
CREATE TABLE IF NOT EXISTS culprits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_ts INTEGER NOT NULL,
    scope TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    parent_host TEXT,
    cluster_id TEXT,
    resource TEXT NOT NULL,
    score REAL NOT NULL,
    metrics_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_culprits_lookup ON culprits (scope, bucket_ts DESC, entity_id);
"""


class CulpritStore:
    """Rolling ring store for bounded Plane B Top-K culprit snapshots."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        *,
        max_rows: int = 50000,
    ) -> None:
        self._max_rows = max(100, int(max_rows))
        self._lock = threading.Lock()
        self._db_path = Path(db_path) if db_path else None
        self._conn: Optional[sqlite3.Connection] = None
        self._mem: Deque[Dict[str, Any]] = deque(maxlen=self._max_rows)

        if self._db_path is not None:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(_DDL)
            self._conn.commit()

    def record(
        self,
        bucket_ts: int,
        scope: str,
        items: Sequence[Dict[str, Any]],
    ) -> None:
        bounded = list(items)[:25]
        if not bounded:
            return
        with self._lock:
            if self._conn is not None:
                self._conn.executemany(
                    """
                    INSERT INTO culprits (
                        bucket_ts, scope, entity_type, entity_id,
                        parent_host, cluster_id, resource, score, metrics_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            int(bucket_ts),
                            str(scope),
                            str(it.get("entity_type") or "vm"),
                            str(it.get("entity_id") or ""),
                            it.get("parent_host"),
                            it.get("cluster_id"),
                            str(it.get("resource") or "cpu"),
                            float(it.get("score") or 0.0),
                            json.dumps(it.get("metrics") or {}, sort_keys=True),
                        )
                        for it in bounded
                    ],
                )
                # O(log N) primary-key B-tree cutoff avoids O(N) SELECT COUNT(*) table scan
                max_row = self._conn.execute("SELECT MAX(id) FROM culprits").fetchone()
                if max_row and max_row[0] is not None:
                    cutoff_id = int(max_row[0]) - self._max_rows
                    if cutoff_id > 0:
                        self._conn.execute("DELETE FROM culprits WHERE id <= ?", (cutoff_id,))
                self._conn.commit()
            else:
                for it in bounded:
                    entry = dict(it)
                    entry["bucket_ts"] = int(bucket_ts)
                    entry["scope"] = str(scope)
                    self._mem.append(entry)

    def latest(
        self,
        scope: str,
        *,
        k: int = 25,
        parent_host: Optional[str] = None,
        cluster_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(25, int(k)))
        with self._lock:
            if self._conn is not None:
                row = self._conn.execute(
                    "SELECT MAX(bucket_ts) FROM culprits WHERE scope = ?",
                    (str(scope),),
                ).fetchone()
                if not row or row[0] is None:
                    return []
                max_ts = int(row[0])
                clauses = ["scope = ?", "bucket_ts = ?"]
                params: List[Any] = [str(scope), max_ts]
                if parent_host:
                    clauses.append("parent_host = ?")
                    params.append(parent_host)
                if cluster_id:
                    clauses.append("cluster_id = ?")
                    params.append(cluster_id)
                params.append(limit)
                cur = self._conn.execute(
                    f"""
                    SELECT entity_type, entity_id, parent_host, cluster_id, resource, score, metrics_json
                    FROM culprits
                    WHERE {' AND '.join(clauses)}
                    ORDER BY score DESC, entity_id ASC
                    LIMIT ?
                    """,
                    params,
                )
                return [
                    {
                        "entity_type": r[0],
                        "entity_id": r[1],
                        "parent_host": r[2],
                        "cluster_id": r[3],
                        "resource": r[4],
                        "score": r[5],
                        "metrics": json.loads(r[6]),
                    }
                    for r in cur.fetchall()
                ]

            matching = [r for r in self._mem if r.get("scope") == scope]
            if not matching:
                return []
            max_ts = max(int(r["bucket_ts"]) for r in matching)
            filtered = [r for r in matching if int(r["bucket_ts"]) == max_ts]
            if parent_host:
                filtered = [r for r in filtered if r.get("parent_host") == parent_host]
            if cluster_id:
                filtered = [r for r in filtered if r.get("cluster_id") == cluster_id]
            filtered.sort(key=lambda r: (-float(r.get("score") or 0.0), str(r.get("entity_id") or "")))
            return [
                {
                    "entity_type": r["entity_type"],
                    "entity_id": r["entity_id"],
                    "parent_host": r.get("parent_host"),
                    "cluster_id": r.get("cluster_id"),
                    "resource": r["resource"],
                    "score": r["score"],
                    "metrics": dict(r.get("metrics") or {}),
                }
                for r in filtered[:limit]
            ]

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
