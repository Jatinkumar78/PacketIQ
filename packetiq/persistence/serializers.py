"""
Pure mappers: in-memory domain objects → plain ``dict`` rows for the evidence
store.

No database access and no SQLAlchemy import, so these are trivially unit-testable
and can never fabricate a value: every field is read from something an extractor
or the detection / correlation engine already produced.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from packetiq.reconstruction import classify_file


def new_analysis_id() -> str:
    """A fresh opaque id for one analysis row."""
    return uuid.uuid4().hex


def _enum_str(value) -> str:
    """The string form of an enum member (``EventType``/``Severity``) or plain value."""
    return str(getattr(value, "value", value) or "")


def _json_safe(obj):
    """Coerce a detector's free-form ``evidence`` into JSON-serialisable form.

    Detectors put sets, tuples and occasionally raw bytes in evidence dicts;
    none of those survive a JSON column as-is, so they are normalised here rather
    than risking a write that silently drops the whole analysis.
    """
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_json_safe(v) for v in obj]
    if isinstance(obj, bytes):
        return obj.decode("utf-8", "replace")
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


def _mitre(technique) -> dict:
    """One MitreTechnique → a plain dict."""
    return {
        "tactic_id": getattr(technique, "tactic_id", "") or "",
        "tactic_name": getattr(technique, "tactic_name", "") or "",
        "technique_id": getattr(technique, "technique_id", "") or "",
        "technique_name": getattr(technique, "technique_name", "") or "",
    }


def analysis_row(
    result,
    events,
    chains,
    risk,
    *,
    source_filename: str,
    source_kind: str = "pcap",
    source_sha256: str = "",
    engine_version: str = "",
    analysis_id: str | None = None,
    created_at: str | None = None,
) -> dict:
    """The single ``evidence_analysis`` row for one analysed capture."""
    top_sources = getattr(risk, "top_sources", None) or []
    return {
        "id": analysis_id or new_analysis_id(),
        "created_at": created_at or datetime.now(UTC).isoformat(),
        "source_filename": source_filename or "",
        "source_kind": source_kind or "pcap",
        "source_sha256": source_sha256 or "",
        "total_packets": int(getattr(result, "total_packets", 0) or 0),
        "total_bytes": int(getattr(result, "total_bytes", 0) or 0),
        "capture_start": float(getattr(result, "capture_start", 0.0) or 0.0),
        "capture_end": float(getattr(result, "capture_end", 0.0) or 0.0),
        "risk_score": int(getattr(risk, "score", 0) or 0),
        "risk_tier": getattr(risk, "tier", "") or "",
        "event_count": len(events),
        "chain_count": len(chains),
        "top_attacker": top_sources[0] if top_sources else "",
        "engine_version": engine_version or "",
    }


def event_rows(events) -> list[dict]:
    """One ``evidence_event`` row per DetectionEvent, in order."""
    rows = []
    for e in events:
        rows.append(
            {
                "event_type": _enum_str(e.event_type),
                "severity": _enum_str(e.severity),
                "src_ip": e.src_ip or "",
                "dst_ip": e.dst_ip or "",
                "dst_port": e.dst_port,
                "protocol": e.protocol or "",
                "timestamp": float(e.timestamp or 0.0),
                "packet_count": int(e.packet_count or 0),
                "confidence": float(e.confidence if e.confidence is not None else 1.0),
                "description": e.description or "",
                "evidence": _json_safe(e.evidence or {}),
            }
        )
    return rows


def chain_rows(chains) -> list[dict]:
    """One ``evidence_chain`` row per AttackChain (event links are added by the repo)."""
    rows = []
    for c in chains:
        rows.append(
            {
                "chain_uid": c.chain_id or "",
                "name": c.name or "",
                "description": c.description or "",
                "severity": _enum_str(c.severity),
                "confidence": float(c.confidence or 0.0),
                "first_seen": float(c.first_seen or 0.0),
                "last_seen": float(c.last_seen or 0.0),
                "primary_phase": c.primary_phase or "",
                "analyst_note": c.analyst_note or "",
                "attacker_ips": sorted(str(x) for x in c.attacker_ips),
                "target_ips": sorted(str(x) for x in c.target_ips),
                "mitre_techniques": [_mitre(t) for t in c.mitre_techniques],
                "kill_chain_phases": [str(p) for p in c.kill_chain_phases],
            }
        )
    return rows


def _files(file_transfers) -> list[dict]:
    """The carved-file list out of ``result.file_transfers`` (defensive about shape)."""
    if isinstance(file_transfers, dict):
        return file_transfers.get("files", []) or []
    return []


def file_rows(file_transfers) -> list[dict]:
    """One ``evidence_file`` row per carved file."""
    rows = []
    for f in _files(file_transfers):
        rows.append(
            {
                "name": f.get("name", ""),
                "url": f.get("url", ""),
                "file_type": f.get("file_type", ""),
                "is_executable": bool(f.get("is_executable", False)),
                "size": int(f.get("size", 0) or 0),
                "client": f.get("client", ""),
                "server": f.get("server", ""),
                "server_port": f.get("server_port"),
                "content_type": f.get("content_type", ""),
                "first_seen": float(f.get("first_seen", 0.0) or 0.0),
                "md5": f.get("md5", ""),
                "sha1": f.get("sha1", ""),
                "sha256": f.get("sha256", ""),
                "malicious": bool(f.get("malicious", False)),
                "malware_label": f.get("malware_label", ""),
                "malware_source": f.get("malware_source", ""),
                "reconstruction_status": classify_file(f).value,
            }
        )
    return rows


def entity_rows(events, file_transfers) -> list[dict]:
    """Observed, deduplicated entities derived from the events and carved files.

    Phase 1 records only what was directly observed: the IP addresses that appear
    on events, and the carved files keyed by SHA-256. No inference, no edges.
    """
    seen: set = set()
    rows: list[dict] = []

    def _add(entity_type: str, value, label: str = "", attributes: dict | None = None) -> None:
        value = str(value or "")
        if not value:
            return
        key = (entity_type, value)
        if key in seen:
            return
        seen.add(key)
        rows.append(
            {
                "entity_type": entity_type,
                "value": value,
                "label": label or "",
                "observed": True,
                "attributes": attributes or {},
            }
        )

    for e in events:
        _add("ip", e.src_ip)
        _add("ip", e.dst_ip)
    for f in file_rows(file_transfers):
        _add(
            "file",
            f["sha256"],
            label=f["malware_label"] or f["file_type"],
            attributes={"name": f["name"], "size": f["size"], "sha256": f["sha256"]},
        )
    return rows
