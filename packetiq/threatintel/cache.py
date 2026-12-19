"""A small local cache of provider verdicts.

Free-tier threat-intel quotas are tiny (VirusTotal public is 4 lookups/min), so a
re-run must not re-spend them. Verdicts are cached in a local SQLite file keyed by
(provider, kind, indicator) with a TTL. The path comes from ``$PACKETIQ_TI_CACHE``,
else ``~/.packetiq/ti_cache.db``; tests pass ``:memory:`` or a temp path.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

_DEFAULT_TTL = 24 * 3600   # seconds


def default_path() -> str:
    env = os.environ.get("PACKETIQ_TI_CACHE")
    if env:
        return env
    return str(Path.home() / ".packetiq" / "ti_cache.db")


class IntelCache:
    """A (provider, kind, indicator) -> verdict store with per-row expiry."""

    def __init__(self, path: str | None = None, ttl: int = _DEFAULT_TTL, now=time.time):
        self.path = path or default_path()
        self.ttl = ttl
        self._now = now
        # Best-effort, like the evidence store: the cache only saves re-spending a
        # free-tier quota, so an unwritable path (read-only HOME/rootfs, locked DB)
        # must degrade to "no cache", never crash the threat-intel lookup.
        self._conn: sqlite3.Connection | None = None
        try:
            if self.path != ":memory:":
                Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.path)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS verdicts ("
                "provider TEXT, kind TEXT, indicator TEXT, fetched REAL, payload TEXT, "
                "PRIMARY KEY (provider, kind, indicator))")
            conn.commit()
            self._conn = conn
        except (sqlite3.Error, OSError):
            self._conn = None

    def _execute(self, sql: str, params: tuple, *, commit: bool = False):
        """Run one statement best-effort; a disabled or failing cache is a no-op."""
        if self._conn is None:
            return None
        try:
            cur = self._conn.execute(sql, params)
            if commit:
                self._conn.commit()
            return cur
        except sqlite3.Error:
            return None

    def get(self, provider: str, kind: str, indicator: str) -> dict | None:
        cur = self._execute(
            "SELECT fetched, payload FROM verdicts "
            "WHERE provider=? AND kind=? AND indicator=?",
            (provider, kind, indicator))
        row = cur.fetchone() if cur is not None else None
        if row is None:
            return None
        fetched, payload = row
        if self._now() - fetched > self.ttl:
            return None
        return json.loads(payload)

    def put(self, provider: str, kind: str, indicator: str, payload: dict) -> None:
        self._execute(
            "INSERT OR REPLACE INTO verdicts VALUES (?,?,?,?,?)",
            (provider, kind, indicator, self._now(), json.dumps(payload)), commit=True)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
