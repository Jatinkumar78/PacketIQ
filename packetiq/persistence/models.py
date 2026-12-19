"""
SQLAlchemy ORM models for the PacketIQ evidence store (3.0 — Phase 1).

A local-first, **additive** persistence layer. Analysing a capture still runs
entirely in memory and produces exactly the same events, chains and reports it
did in 2.x; this schema merely records those results so the later 3.0 phases
(reconstruction vault, investigation graph, incident & response audit) have a
durable, queryable backbone to build on.

Nothing here invents data. Every column is written from a value an extractor or
the detection / correlation engine already produced — see ``serializers.py``.

Tables
------
``evidence_analysis``     one row per analysed capture (the incident container)
``evidence_event``        one row per :class:`~packetiq.detection.models.DetectionEvent`
``evidence_chain``        one row per :class:`~packetiq.correlation.models.AttackChain`
``evidence_chain_event``  chain ↔ event association (preserves the in-memory links)
``evidence_file``         files carved from reassembled streams (hashes + PRE status)
``evidence_entity``       observed, typed entities (ip / host / file / domain / user)
``evidence_relationship`` typed edges between entities — schema foundation; the
                          Investigation Graph (Phase 5) is what populates it.
"""

from __future__ import annotations

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Float,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Declarative base for every evidence-store table."""


# Chain ↔ event association. A correlated chain references the very same
# DetectionEvent objects the detectors emitted; this table persists that linkage
# so a stored chain can still be expanded to its member events.
chain_event = Table(
    "evidence_chain_event",
    Base.metadata,
    Column("chain_id", ForeignKey("evidence_chain.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", ForeignKey("evidence_event.id", ondelete="CASCADE"), primary_key=True),
)


class Analysis(Base):
    __tablename__ = "evidence_analysis"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    created_at: Mapped[str] = mapped_column(String, index=True, default="")
    source_filename: Mapped[str] = mapped_column(String, default="")
    source_kind: Mapped[str] = mapped_column(String, default="pcap")
    source_sha256: Mapped[str] = mapped_column(String, default="")
    total_packets: Mapped[int] = mapped_column(Integer, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, default=0)
    capture_start: Mapped[float] = mapped_column(Float, default=0.0)
    capture_end: Mapped[float] = mapped_column(Float, default=0.0)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_tier: Mapped[str] = mapped_column(String, default="")
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    chain_count: Mapped[int] = mapped_column(Integer, default=0)
    top_attacker: Mapped[str] = mapped_column(String, default="")
    engine_version: Mapped[str] = mapped_column(String, default="")

    events: Mapped[list[Event]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    chains: Mapped[list[Chain]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    files: Mapped[list[EvidenceFile]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    entities: Mapped[list[Entity]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    edges: Mapped[list[Relationship]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    responses: Mapped[list[ResponseRecord]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )


class Event(Base):
    __tablename__ = "evidence_event"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_analysis.id", ondelete="CASCADE"), index=True
    )
    event_type: Mapped[str] = mapped_column(String, index=True, default="")
    severity: Mapped[str] = mapped_column(String, index=True, default="")
    src_ip: Mapped[str] = mapped_column(String, default="")
    dst_ip: Mapped[str] = mapped_column(String, default="")
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String, default="")
    timestamp: Mapped[float] = mapped_column(Float, default=0.0)
    packet_count: Mapped[int] = mapped_column(Integer, default=0)
    confidence: Mapped[float] = mapped_column(Float, default=1.0)
    description: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)

    analysis: Mapped[Analysis] = relationship(back_populates="events")
    chains: Mapped[list[Chain]] = relationship(secondary=chain_event, back_populates="events")


class Chain(Base):
    __tablename__ = "evidence_chain"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_analysis.id", ondelete="CASCADE"), index=True
    )
    chain_uid: Mapped[str] = mapped_column(String, default="")
    name: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String, default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    first_seen: Mapped[float] = mapped_column(Float, default=0.0)
    last_seen: Mapped[float] = mapped_column(Float, default=0.0)
    primary_phase: Mapped[str] = mapped_column(String, default="")
    analyst_note: Mapped[str] = mapped_column(Text, default="")
    attacker_ips: Mapped[list] = mapped_column(JSON, default=list)
    target_ips: Mapped[list] = mapped_column(JSON, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    kill_chain_phases: Mapped[list] = mapped_column(JSON, default=list)

    analysis: Mapped[Analysis] = relationship(back_populates="chains")
    events: Mapped[list[Event]] = relationship(secondary=chain_event, back_populates="chains")


class EvidenceFile(Base):
    __tablename__ = "evidence_file"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_analysis.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String, default="")
    url: Mapped[str] = mapped_column(Text, default="")
    file_type: Mapped[str] = mapped_column(String, default="")
    is_executable: Mapped[bool] = mapped_column(Boolean, default=False)
    size: Mapped[int] = mapped_column(Integer, default=0)
    client: Mapped[str] = mapped_column(String, default="")
    server: Mapped[str] = mapped_column(String, default="")
    server_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_type: Mapped[str] = mapped_column(String, default="")
    first_seen: Mapped[float] = mapped_column(Float, default=0.0)
    md5: Mapped[str] = mapped_column(String, default="")
    sha1: Mapped[str] = mapped_column(String, default="")
    sha256: Mapped[str] = mapped_column(String, index=True, default="")
    malicious: Mapped[bool] = mapped_column(Boolean, default=False)
    malware_label: Mapped[str] = mapped_column(String, default="")
    malware_source: Mapped[str] = mapped_column(String, default="")
    # Reconstruction-status taxonomy foundation. A file that appears in
    # ``result.file_transfers`` was fully reassembled and identified, so Phase 1
    # records it as COMPLETE — a true statement, not a placeholder. The PARTIAL /
    # ENCRYPTED / UNSUPPORTED / FAILED values arrive with the Phase 2 PRE slice.
    reconstruction_status: Mapped[str] = mapped_column(String, default="COMPLETE")
    # File forensics (3.0 Phase 3): entropy, MIME and, for a PE, its structure
    # (sections, imports, signing-table presence). Added by the v2 migration
    # (``migrations._m0002_file_forensics``) so an existing v1 database upgrades.
    forensics: Mapped[dict] = mapped_column(JSON, default=dict)

    analysis: Mapped[Analysis] = relationship(back_populates="files")


class Entity(Base):
    __tablename__ = "evidence_entity"
    __table_args__ = (
        UniqueConstraint("analysis_id", "entity_type", "value", name="uq_entity_per_analysis"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_analysis.id", ondelete="CASCADE"), index=True
    )
    entity_type: Mapped[str] = mapped_column(String, index=True, default="")  # ip|host|file|domain|user
    value: Mapped[str] = mapped_column(String, index=True, default="")
    label: Mapped[str] = mapped_column(String, default="")
    # observed=True means seen on the wire. Inferred entities (observed=False) are a
    # deliberate Phase-5 concept; Phase 1 only ever records observed facts.
    observed: Mapped[bool] = mapped_column(Boolean, default=True)
    attributes: Mapped[dict] = mapped_column(JSON, default=dict)

    analysis: Mapped[Analysis] = relationship(back_populates="entities")


class Relationship(Base):
    """A typed edge between two entities.

    Defined now as part of the unified schema, but **not populated in Phase 1**:
    building observed-vs-inferred edges is the Investigation Graph (Phase 5).
    """

    __tablename__ = "evidence_relationship"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_analysis.id", ondelete="CASCADE"), index=True
    )
    src_entity_id: Mapped[int] = mapped_column(ForeignKey("evidence_entity.id", ondelete="CASCADE"))
    dst_entity_id: Mapped[int] = mapped_column(ForeignKey("evidence_entity.id", ondelete="CASCADE"))
    rel_type: Mapped[str] = mapped_column(String, default="")
    observed: Mapped[bool] = mapped_column(Boolean, default=True)
    attributes: Mapped[dict] = mapped_column(JSON, default=dict)

    analysis: Mapped[Analysis] = relationship(back_populates="edges")


class ResponseRecord(Base):
    """An append-only record of one advisory response action (3.0 — Phase 7).

    The response plan is recommendations only — PacketIQ captures passively and never
    enforces — so this table is an audit of *what was advised* for an analysis. It is
    written once, alongside the analysis's events, and never mutated afterwards.
    """

    __tablename__ = "evidence_response_action"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_analysis.id", ondelete="CASCADE"), index=True
    )
    action_kind: Mapped[str] = mapped_column(String, index=True, default="")  # block_ip|isolate_host|…
    level: Mapped[str] = mapped_column(String, default="")                    # L1|L2|L3
    target: Mapped[str] = mapped_column(String, default="")
    severity: Mapped[str] = mapped_column(String, default="")
    rationale: Mapped[str] = mapped_column(Text, default="")
    reversible: Mapped[bool] = mapped_column(Boolean, default=True)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    commands: Mapped[dict] = mapped_column(JSON, default=dict)

    analysis: Mapped[Analysis] = relationship(back_populates="responses")
