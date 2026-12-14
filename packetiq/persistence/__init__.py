"""
PacketIQ evidence store — local-first SQLite + SQLAlchemy persistence (3.0 Phase 1).

Additive foundation for the 3.0 data model. 2.x behaviour is unchanged: analysis
still runs in memory and produces the same events, chains and reports; this
package records those results so later phases have a durable, queryable schema.
"""

from packetiq.persistence.database import (
    evidence_db_path,
    get_engine,
    make_engine,
    reset_engine,
)
from packetiq.persistence.migrations import SCHEMA_VERSION, migrate
from packetiq.persistence.repository import get_analysis, list_analyses, persist_analysis

__all__ = [
    "SCHEMA_VERSION",
    "evidence_db_path",
    "get_analysis",
    "get_engine",
    "list_analyses",
    "make_engine",
    "migrate",
    "persist_analysis",
    "reset_engine",
]
