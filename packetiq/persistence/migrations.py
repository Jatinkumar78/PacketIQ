"""
A minimal, dependency-free migration runner for the evidence store.

SQLite's ``PRAGMA user_version`` records the applied schema version. Each entry
in :data:`MIGRATIONS` upgrades the schema by exactly one version; a later 3.0
phase adds a column or table by appending a new callable. This keeps migrations
fully testable and adds no Alembic dependency (which would also drag large,
hard-to-cover generated boilerplate into a package the gate measures at 100 %).
"""

from __future__ import annotations

from collections.abc import Callable

from sqlalchemy.engine import Connection, Engine

from packetiq.persistence.models import Base


def _user_version(conn: Connection) -> int:
    """Read SQLite's ``PRAGMA user_version`` (0 on a fresh database)."""
    return conn.exec_driver_sql("PRAGMA user_version").scalar() or 0


def _set_user_version(conn: Connection, version: int) -> None:
    # PRAGMA values cannot be bound parameters, so the (int-coerced) version is
    # interpolated. It never comes from user input.
    conn.exec_driver_sql(f"PRAGMA user_version = {int(version)}")


def _has_column(conn: Connection, table: str, column: str) -> bool:
    """Whether ``table`` already has ``column`` (table name is a literal, never user
    input). Lets an ``ADD COLUMN`` migration be a no-op on a database that already
    has the column — the case for any database first created under a later model."""
    rows = conn.exec_driver_sql(f"PRAGMA table_info({table})").fetchall()
    return any(row[1] == column for row in rows)


def _m0001_initial(conn: Connection) -> None:
    """v1 — create the full Phase 1 evidence schema."""
    Base.metadata.create_all(bind=conn)


def _m0002_file_forensics(conn: Connection) -> None:
    """v2 — add ``evidence_file.forensics`` (JSON: entropy, MIME, PE structure).

    A database created fresh under the current model already has the column
    (``create_all`` in v1 builds the current ``EvidenceFile``), so this only adds it
    to a database that was first created under v1 — the real point of the runner.
    """
    if not _has_column(conn, "evidence_file", "forensics"):
        conn.exec_driver_sql("ALTER TABLE evidence_file ADD COLUMN forensics JSON")


def _m0003_response_actions(conn: Connection) -> None:
    """v3 — add ``evidence_response_action`` (the Phase 7 advisory response audit).

    As with every table-adding step, a database created fresh under the current model
    already has the table (``create_all`` in v1 now builds ``ResponseRecord`` too), so
    ``checkfirst`` makes this a no-op there and it only creates the table for a database
    that was first made under v1 or v2.
    """
    Base.metadata.tables["evidence_response_action"].create(bind=conn, checkfirst=True)


# Ordered: index ``i`` upgrades version ``i`` to version ``i + 1``.
MIGRATIONS: list[Callable[[Connection], None]] = [
    _m0001_initial,
    _m0002_file_forensics,
    _m0003_response_actions,
]

#: The schema version a fully-migrated database reports.
SCHEMA_VERSION = len(MIGRATIONS)


def migrate(engine: Engine) -> int:
    """Bring ``engine``'s database up to :data:`SCHEMA_VERSION`.

    Idempotent and cheap: an already-current database applies nothing. Returns
    the resulting schema version.
    """
    with engine.begin() as conn:
        version = _user_version(conn)
        for index in range(version, len(MIGRATIONS)):
            MIGRATIONS[index](conn)
            _set_user_version(conn, index + 1)
    return len(MIGRATIONS)
