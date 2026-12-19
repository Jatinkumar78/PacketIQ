"""
Write analyses into, and read them back out of, the evidence store.

``persist_analysis`` is the one write path; the web app and CLI call it
best-effort right after an analysis finishes, exactly where the 2.x
analysis-history summary is already recorded. The read helpers back the
``/api/evidence-store`` endpoints.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from packetiq.persistence import serializers
from packetiq.persistence.database import get_engine
from packetiq.persistence.migrations import migrate
from packetiq.persistence.models import (
    Analysis,
    Chain,
    Entity,
    Event,
    EvidenceFile,
    Relationship,
    ResponseRecord,
)
from packetiq.reconstruction import ReconstructionStatus


def persist_analysis(
    result,
    events,
    chains,
    risk,
    *,
    source_filename: str,
    source_kind: str = "pcap",
    source_sha256: str = "",
    engine_version: str = "",
    engine: Engine | None = None,
) -> str:
    """Persist one finished analysis and return its new analysis id.

    Additive and read-nothing-back: callers in the analysis path wrap this in a
    best-effort guard so a storage problem can never fail an analysis.
    """
    eng = engine or get_engine()
    migrate(eng)

    file_transfers = getattr(result, "file_transfers", {})
    arow = serializers.analysis_row(
        result,
        events,
        chains,
        risk,
        source_filename=source_filename,
        source_kind=source_kind,
        source_sha256=source_sha256,
        engine_version=engine_version,
    )

    with Session(eng) as session, session.begin():
        analysis = Analysis(**arow)
        session.add(analysis)

        # Insert events, keyed by their in-memory identity so a chain can be
        # linked to the very same event objects the correlation engine grouped.
        ev_by_identity: dict[int, Event] = {}
        for src_event, row in zip(events, serializers.event_rows(events), strict=True):
            ev = Event(analysis_id=analysis.id, **row)
            ev_by_identity[id(src_event)] = ev
            session.add(ev)

        for src_chain, row in zip(chains, serializers.chain_rows(chains), strict=True):
            chain = Chain(analysis_id=analysis.id, **row)
            chain.events = [
                ev_by_identity[id(e)] for e in src_chain.events if id(e) in ev_by_identity
            ]
            session.add(chain)

        for row in serializers.file_rows(file_transfers):
            session.add(EvidenceFile(analysis_id=analysis.id, **row))

        # Investigation graph (Phase 5): typed entities and typed, provenance-tagged
        # edges. Entities are inserted and flushed first so each edge can reference its
        # endpoints by the autoincrement id the database assigns.
        entities, relationships = serializers.graph_rows(result, events, chains)
        entity_by_key: dict[tuple[str, str], Entity] = {}
        for row in entities:
            entity = Entity(analysis_id=analysis.id, **row)
            entity_by_key[(row["entity_type"], row["value"])] = entity
            session.add(entity)
        session.flush()
        for row in relationships:
            src = entity_by_key[(row["src_type"], row["src_value"])]
            dst = entity_by_key[(row["dst_type"], row["dst_value"])]
            session.add(
                Relationship(
                    analysis_id=analysis.id,
                    src_entity_id=src.id,
                    dst_entity_id=dst.id,
                    rel_type=row["rel_type"],
                    observed=row["observed"],
                    attributes=row["attributes"],
                )
            )

        # Response plan (Phase 7): an append-only audit of the advisory actions. Written
        # once here with the analysis and never mutated — PacketIQ never enforces.
        for row in serializers.response_rows(result, events, chains):
            session.add(ResponseRecord(analysis_id=analysis.id, **row))

        return analysis.id


def _analysis_summary(a: Analysis) -> dict:
    return {
        "id": a.id,
        "created_at": a.created_at,
        "source_filename": a.source_filename,
        "source_kind": a.source_kind,
        "source_sha256": a.source_sha256,
        "total_packets": a.total_packets,
        "total_bytes": a.total_bytes,
        "capture_start": a.capture_start,
        "capture_end": a.capture_end,
        "risk_score": a.risk_score,
        "risk_tier": a.risk_tier,
        "event_count": a.event_count,
        "chain_count": a.chain_count,
        "top_attacker": a.top_attacker,
        "engine_version": a.engine_version,
    }


def _event_out(e: Event) -> dict:
    return {
        "id": e.id,
        "event_type": e.event_type,
        "severity": e.severity,
        "src_ip": e.src_ip,
        "dst_ip": e.dst_ip,
        "dst_port": e.dst_port,
        "protocol": e.protocol,
        "timestamp": e.timestamp,
        "packet_count": e.packet_count,
        "confidence": e.confidence,
        "description": e.description,
        "evidence": e.evidence,
    }


def _chain_out(c: Chain) -> dict:
    return {
        "id": c.id,
        "chain_uid": c.chain_uid,
        "name": c.name,
        "description": c.description,
        "severity": c.severity,
        "confidence": c.confidence,
        "first_seen": c.first_seen,
        "last_seen": c.last_seen,
        "primary_phase": c.primary_phase,
        "analyst_note": c.analyst_note,
        "attacker_ips": c.attacker_ips,
        "target_ips": c.target_ips,
        "mitre_techniques": c.mitre_techniques,
        "kill_chain_phases": c.kill_chain_phases,
        "event_ids": [e.id for e in c.events],
    }


def _file_out(f: EvidenceFile) -> dict:
    return {
        "id": f.id,
        "name": f.name,
        "url": f.url,
        "file_type": f.file_type,
        "is_executable": f.is_executable,
        "size": f.size,
        "client": f.client,
        "server": f.server,
        "server_port": f.server_port,
        "content_type": f.content_type,
        "first_seen": f.first_seen,
        "md5": f.md5,
        "sha1": f.sha1,
        "sha256": f.sha256,
        "malicious": f.malicious,
        "malware_label": f.malware_label,
        "malware_source": f.malware_source,
        "reconstruction_status": f.reconstruction_status,
        "forensics": f.forensics or {},
    }


def _entity_out(en: Entity) -> dict:
    return {
        "id": en.id,
        "entity_type": en.entity_type,
        "value": en.value,
        "label": en.label,
        "observed": en.observed,
        "attributes": en.attributes,
    }


def _relationship_out(r: Relationship) -> dict:
    return {
        "id": r.id,
        "src_entity_id": r.src_entity_id,
        "dst_entity_id": r.dst_entity_id,
        "rel_type": r.rel_type,
        "observed": r.observed,
        "attributes": r.attributes,
    }


def _response_out(r: ResponseRecord) -> dict:
    return {
        "id": r.id,
        "action_kind": r.action_kind,
        "level": r.level,
        "target": r.target,
        "severity": r.severity,
        "rationale": r.rationale,
        "reversible": r.reversible,
        "evidence": r.evidence,
        "commands": r.commands,
    }


def list_analyses(limit: int = 50, *, engine: Engine | None = None) -> list[dict]:
    """Recent analyses, newest first, as summary dicts."""
    eng = engine or get_engine()
    migrate(eng)
    with Session(eng) as session:
        stmt = select(Analysis).order_by(Analysis.created_at.desc()).limit(max(1, int(limit)))
        return [_analysis_summary(a) for a in session.scalars(stmt)]


def get_analysis(analysis_id: str, *, engine: Engine | None = None) -> dict | None:
    """Full detail for one analysis (events, chains, files, entities), or None."""
    eng = engine or get_engine()
    migrate(eng)
    with Session(eng) as session:
        a = session.get(Analysis, analysis_id)
        if a is None:
            return None
        data = _analysis_summary(a)
        data["events"] = [_event_out(e) for e in a.events]
        data["chains"] = [_chain_out(c) for c in a.chains]
        data["files"] = [_file_out(f) for f in a.files]
        data["entities"] = [_entity_out(en) for en in a.entities]
        data["relationships"] = [_relationship_out(r) for r in a.edges]
        data["response_actions"] = [_response_out(r) for r in a.responses]
        data["reconstruction"] = _reconstruction_summary(data["files"])
        return data


def _reconstruction_summary(files: list[dict]) -> dict:
    """Counts per reconstruction status over the stored files, so the persisted
    record is self-describing about capture fidelity without re-reading the pcap."""
    counts = {status.value: 0 for status in ReconstructionStatus}
    for f in files:
        status = f.get("reconstruction_status") or ReconstructionStatus.COMPLETE.value
        counts[status] = counts.get(status, 0) + 1
    return {"counts": counts}
