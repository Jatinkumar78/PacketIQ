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
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS verdicts ("
            "provider TEXT, kind TEXT, indicator TEXT, fetched REAL, payload TEXT, "
            "PRIMARY KEY (provider, kind, indicator))")
        self._conn.commit()

    def get(self, provider: str, kind: str, indicator: str) -> dict | None:
        row = self._conn.execute(
            "SELECT fetched, payload FROM verdicts "
            "WHERE provider=? AND kind=? AND indicator=?",
            (provider, kind, indicator)).fetchone()
        if row is None:
            return None
        fetched, payload = row
        if self._now() - fetched > self.ttl:
            return None
        return json.loads(payload)

    def put(self, provider: str, kind: str, indicator: str, payload: dict) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO verdicts VALUES (?,?,?,?,?)",
            (provider, kind, indicator, self._now(), json.dumps(payload)))
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
