"""
Engine + database-path resolution for the evidence store.

Local-first, like the rest of PacketIQ: the database is a single SQLite file
under the user's home directory, overridable with an environment variable, and
nothing here ever touches the network.

DB location: ``$PACKETIQ_EVIDENCE_DB`` (a path, or ``:memory:`` for an ephemeral
in-process database), else ``~/.packetiq/evidence.db``.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.pool import StaticPool

_MEMORY = ":memory:"

# Process-wide engine cache. A web app should reuse one engine (and its
# connection pool) rather than build one per request; tests point
# ``$PACKETIQ_EVIDENCE_DB`` at a fresh file each time and call ``reset_engine()``.
_engine: Engine | None = None


def evidence_db_path() -> Path:
    """Resolve the evidence database path from the environment, else the default."""
    env = os.environ.get("PACKETIQ_EVIDENCE_DB")
    if env:
        return Path(env)
    return Path.home() / ".packetiq" / "evidence.db"


def _db_url(target) -> str:
    """Build the SQLAlchemy URL for ``target`` (a path or ``:memory:``).

    For a real file the parent directory is created and locked to the owner —
    the evidence store can reference sensitive captures, exactly like the
    analysis-history database does.
    """
    if str(target) == _MEMORY:
        return "sqlite+pysqlite:///:memory:"
    path = Path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(Exception):
        os.chmod(path.parent, 0o700)
    return f"sqlite+pysqlite:///{path}"


def make_engine(path=None, *, echo: bool = False) -> Engine:
    """Create a new SQLite engine for ``path`` (default: :func:`evidence_db_path`).

    ``check_same_thread`` is disabled because the FastAPI app services requests
    from a thread pool; SQLite's own locking keeps writes serialised. An
    in-memory database additionally uses a single shared connection
    (:class:`StaticPool`) so every session sees the same data.
    """
    target = path if path is not None else evidence_db_path()
    url = _db_url(target)
    if str(target) == _MEMORY:
        return create_engine(
            url,
            echo=echo,
            future=True,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    return create_engine(
        url,
        echo=echo,
        future=True,
        connect_args={"check_same_thread": False},
    )


def get_engine() -> Engine:
    """Return the process-wide engine, creating it on first use."""
    global _engine
    if _engine is None:
        _engine = make_engine()
    return _engine


def reset_engine() -> None:
    """Dispose and forget the cached engine (used between isolated test runs)."""
    global _engine
    if _engine is not None:
        _engine.dispose()
    _engine = None
