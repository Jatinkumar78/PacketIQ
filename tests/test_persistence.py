"""
Evidence store (3.0 Phase 1) — the SQLite + SQLAlchemy persistence layer.

Covers the serializers (pure mappers), the engine/path resolution, the
``PRAGMA user_version`` migration runner, and the write/read repository, both
with hand-built objects (for the exact edge shapes) and with the real analysis
pipeline (to prove live DetectionEvent/AttackChain objects round-trip).
"""

from __future__ import annotations

import types
from pathlib import Path

from packetiq.correlation.models import AttackChain, MitreTechnique
from packetiq.detection.models import DetectionEvent, EventType, Severity
from packetiq.persistence import repository, serializers
from packetiq.persistence.database import (
    evidence_db_path,
    get_engine,
    make_engine,
    reset_engine,
)
from packetiq.persistence.migrations import SCHEMA_VERSION, migrate

# ── Serializers ──────────────────────────────────────────────────────────────

def test_json_safe_normalises_every_unserialisable_shape():
    out = serializers._json_safe(
        {"ports": {22, 80}, "pairs": (1, 2), "raw": b"\x00\xffAB", "none": None, "obj": object()}
    )
    assert sorted(out["ports"]) == [22, 80]        # set -> list
    assert out["pairs"] == [1, 2]                  # tuple -> list
    assert isinstance(out["raw"], str)             # bytes -> str
    assert out["none"] is None                     # primitive passes through
    assert isinstance(out["obj"], str)             # anything else -> str()


def test_enum_str_handles_enum_and_plain():
    assert serializers._enum_str(Severity.HIGH) == "HIGH"
    assert serializers._enum_str("PORT_SCAN") == "PORT_SCAN"
    assert serializers._enum_str(None) == ""


def test_files_helper_tolerates_a_non_dict():
    assert serializers._files({"files": [{"sha256": "x"}]}) == [{"sha256": "x"}]
    assert serializers._files(None) == []
    assert serializers._files("nonsense") == []


def test_analysis_row_reads_only_supplied_values():
    result = types.SimpleNamespace(
        total_packets=10, total_bytes=99, capture_start=1.0, capture_end=2.0
    )
    risk = types.SimpleNamespace(score=42, tier="HIGH", top_sources=["1.2.3.4"])
    row = serializers.analysis_row(
        result, [1, 2], [1], risk, source_filename="x.pcap", source_sha256="ab", engine_version="9"
    )
    assert row["total_packets"] == 10
    assert row["event_count"] == 2 and row["chain_count"] == 1
    assert row["top_attacker"] == "1.2.3.4"
    assert row["risk_score"] == 42 and row["risk_tier"] == "HIGH"
    assert row["id"]  # generated when none supplied

    # no top_sources -> empty top_attacker, and an explicit id is honoured
    risk2 = types.SimpleNamespace(score=0, tier="", top_sources=[])
    row2 = serializers.analysis_row(result, [], [], risk2, source_filename="", analysis_id="fixed")
    assert row2["id"] == "fixed" and row2["top_attacker"] == ""


def test_event_and_entity_rows_dedupe_and_skip_blanks():
    e1 = DetectionEvent(EventType.PORT_SCAN, Severity.HIGH, "1.1.1.1", "scan",
                        dst_ip="2.2.2.2", dst_port=22, protocol="tcp", timestamp=1.0,
                        packet_count=3, confidence=0.9, evidence={"n": 1})
    # repeats src 1.1.1.1 (dedup) and has a blank dst_ip (skipped)
    e2 = DetectionEvent(EventType.DOS_FLOOD, Severity.LOW, "1.1.1.1", "flood", dst_ip="")
    rows = serializers.event_rows([e1, e2])
    assert rows[0]["event_type"] == "PORT_SCAN" and rows[0]["dst_port"] == 22
    assert rows[1]["dst_ip"] == ""

    ft = {"files": [{"sha256": "deadbeef", "name": "e.exe", "size": 4, "file_type": "PE",
                     "malware_label": "", "is_executable": True, "server": "2.2.2.2"}]}
    result = types.SimpleNamespace(file_transfers=ft, dns_resolutions={}, winrm={},
                                   kerberos={}, host_names={}, threat_intel={})
    entities, relationships = serializers.graph_rows(result, [e1, e2], [])
    values = sorted((en["entity_type"], en["value"]) for en in entities)
    assert values == [("file", "deadbeef"), ("ip", "1.1.1.1"), ("ip", "2.2.2.2")]
    assert all(en["observed"] for en in entities)
    # The scan is an inferred (attacked) edge; the file 2.2.2.2 served is an observed one.
    rels = {(r["rel_type"], r["observed"]) for r in relationships}
    assert ("attacked", False) in rels
    assert ("served_file", True) in rels


def test_chain_rows_flatten_sets_and_techniques():
    chain = AttackChain(name="c", severity=Severity.CRITICAL, confidence=0.7)
    chain.attacker_ips = {"9.9.9.9"}
    chain.target_ips = {"8.8.8.8"}
    chain.mitre_techniques = [MitreTechnique("TA0043", "Recon", "T1046", "Service Discovery")]
    chain.kill_chain_phases = ["Reconnaissance"]
    row = serializers.chain_rows([chain])[0]
    assert row["attacker_ips"] == ["9.9.9.9"] and row["target_ips"] == ["8.8.8.8"]
    assert row["mitre_techniques"][0]["technique_id"] == "T1046"
    assert row["kill_chain_phases"] == ["Reconnaissance"]
    assert row["severity"] == "CRITICAL"


# ── Database / engine ─────────────────────────────────────────────────────────

def test_evidence_db_path_prefers_env_then_default(monkeypatch, tmp_path):
    monkeypatch.setenv("PACKETIQ_EVIDENCE_DB", str(tmp_path / "e.db"))
    assert evidence_db_path() == tmp_path / "e.db"
    monkeypatch.delenv("PACKETIQ_EVIDENCE_DB", raising=False)
    assert evidence_db_path() == Path.home() / ".packetiq" / "evidence.db"


def test_make_engine_supports_memory_file_and_default(tmp_path, monkeypatch):
    mem = make_engine(":memory:")
    assert migrate(mem) == SCHEMA_VERSION
    f = make_engine(str(tmp_path / "f.db"))
    assert migrate(f) == SCHEMA_VERSION
    monkeypatch.setenv("PACKETIQ_EVIDENCE_DB", str(tmp_path / "default.db"))
    reset_engine()
    assert migrate(make_engine()) == SCHEMA_VERSION  # path=None -> evidence_db_path()


def test_get_engine_is_cached_and_reset(monkeypatch, tmp_path):
    monkeypatch.setenv("PACKETIQ_EVIDENCE_DB", str(tmp_path / "cache.db"))
    reset_engine()
    first = get_engine()
    assert get_engine() is first      # cached
    reset_engine()                    # disposes the live engine
    assert get_engine() is not first  # rebuilt
    reset_engine()                    # idempotent when already cleared


# ── Migrations ─────────────────────────────────────────────────────────────────

def test_migrate_is_idempotent_and_sets_user_version():
    eng = make_engine(":memory:")
    assert migrate(eng) == SCHEMA_VERSION   # fresh db: user_version 0 -> applies all
    assert migrate(eng) == SCHEMA_VERSION   # already current: applies nothing
    with eng.connect() as conn:
        assert conn.exec_driver_sql("PRAGMA user_version").scalar() == SCHEMA_VERSION
    assert SCHEMA_VERSION == 3


def test_v2_adds_the_forensics_column_to_a_legacy_v1_database():
    """A database first created under v1 (no forensics column) upgrades cleanly: the
    v2 migration adds the column instead of failing on a fresh create_all."""
    from packetiq.persistence.migrations import _has_column

    eng = make_engine(":memory:")
    with eng.begin() as conn:
        # a minimal v1-era evidence_file, missing the Phase 3 column
        conn.exec_driver_sql(
            "CREATE TABLE evidence_file (id INTEGER PRIMARY KEY, analysis_id TEXT)")
        conn.exec_driver_sql("PRAGMA user_version = 1")
        assert _has_column(conn, "evidence_file", "forensics") is False
    assert migrate(eng) == SCHEMA_VERSION
    with eng.connect() as conn:
        assert _has_column(conn, "evidence_file", "forensics") is True


def test_v3_adds_the_response_table_to_a_legacy_v2_database():
    """A database first created under v2 (no response-action table) upgrades cleanly: the
    v3 migration creates ``evidence_response_action`` instead of failing a fresh create_all."""
    def _has_table(conn, table: str) -> bool:
        return bool(conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=:n", {"n": table}
        ).fetchone())

    eng = make_engine(":memory:")
    migrate(eng)                                 # bring to current, then drop the v3 table
    with eng.begin() as conn:
        conn.exec_driver_sql("DROP TABLE evidence_response_action")
        conn.exec_driver_sql("PRAGMA user_version = 2")
        assert _has_table(conn, "evidence_response_action") is False
    assert migrate(eng) == SCHEMA_VERSION
    with eng.connect() as conn:
        assert _has_table(conn, "evidence_response_action") is True


# ── Repository round-trip ───────────────────────────────────────────────────────

def _synthetic():
    e1 = DetectionEvent(EventType.PORT_SCAN, Severity.HIGH, "45.33.32.156", "vertical scan",
                        dst_ip="192.168.1.50", dst_port=22, protocol="tcp", timestamp=1.0,
                        packet_count=10, confidence=0.9, evidence={"ports": {22, 80}})
    e2 = DetectionEvent(EventType.CREDENTIAL_EXPOSURE, Severity.CRITICAL, "192.168.1.50",
                        "ftp creds", dst_ip="", protocol="ftp", timestamp=2.0,
                        evidence={"username": "admin"})
    chain = AttackChain(name="Recon->Access", severity=Severity.HIGH, confidence=0.8,
                        first_seen=1.0, last_seen=2.0, primary_phase="Exploitation")
    chain.attacker_ips = {"45.33.32.156"}
    chain.target_ips = {"192.168.1.50"}
    chain.events = [e1, e2]
    chain.mitre_techniques = [MitreTechnique("TA0043", "Recon", "T1046", "Service Discovery")]
    chain.kill_chain_phases = ["Reconnaissance", "Exploitation"]
    result = types.SimpleNamespace(
        total_packets=100, total_bytes=50000, capture_start=1.0, capture_end=2.0,
        external_ips={"45.33.32.156"},
        file_transfers={"files": [{
            "name": "evil.exe", "url": "http://x/evil.exe", "file_type": "PE/EXE (Windows)",
            "is_executable": True, "size": 4096, "client": "192.168.1.50",
            "server": "45.33.32.156", "server_port": 80, "content_type": "application/octet-stream",
            "first_seen": 1.5, "md5": "m", "sha1": "s1", "sha256": "abc123",
            "malicious": True, "malware_label": "Trojan", "malware_source": "MalwareBazaar",
            "forensics": {"entropy": 7.5, "mime_type": "application/octet-stream",
                          "flags": ["high entropy — likely packed, encrypted or compressed"]},
        }], "skipped_flows": []},
    )
    risk = types.SimpleNamespace(score=87, tier="HIGH", top_sources=["45.33.32.156"])
    return result, [e1, e2], [chain], risk


def test_round_trip_synthetic_covers_every_table(tmp_path):
    eng = make_engine(str(tmp_path / "rt.db"))
    result, events, chains, risk = _synthetic()
    aid = repository.persist_analysis(result, events, chains, risk,
                                      source_filename="attack.pcap", source_sha256="deadbeef",
                                      engine_version="2.0.0", engine=eng)
    assert aid

    listed = repository.list_analyses(engine=eng)
    assert len(listed) == 1 and listed[0]["event_count"] == 2

    detail = repository.get_analysis(aid, engine=eng)
    assert len(detail["events"]) == 2
    assert len(detail["chains"]) == 1
    # the chain links the very same two events (identity preserved through persist)
    assert set(detail["chains"][0]["event_ids"]) == {e["id"] for e in detail["events"]}
    assert len(detail["files"]) == 1
    assert detail["files"][0]["reconstruction_status"] == "COMPLETE"
    assert detail["files"][0]["sha256"] == "abc123"
    # the stored record is self-describing about reconstruction fidelity
    assert detail["reconstruction"]["counts"]["COMPLETE"] == 1
    assert detail["reconstruction"]["counts"]["PARTIAL"] == 0
    # file forensics round-trips through the evidence store (Phase 3)
    assert detail["files"][0]["forensics"]["entropy"] == 7.5
    assert detail["files"][0]["forensics"]["flags"]
    # entities: the two IPs plus the carved file
    kinds = sorted((en["entity_type"], en["value"]) for en in detail["entities"])
    assert kinds == [("file", "abc123"), ("ip", "192.168.1.50"), ("ip", "45.33.32.156")]
    # relationships (Phase 5): the inferred attack edge plus the two observed file edges,
    # each resolving to a real entity id with its provenance preserved.
    ent = {en["id"]: (en["entity_type"], en["value"]) for en in detail["entities"]}
    rels = {(ent[r["src_entity_id"]], ent[r["dst_entity_id"]], r["rel_type"], r["observed"])
            for r in detail["relationships"]}
    assert (("ip", "45.33.32.156"), ("ip", "192.168.1.50"), "attacked", False) in rels
    assert (("ip", "45.33.32.156"), ("file", "abc123"), "served_file", True) in rels
    assert (("ip", "192.168.1.50"), ("file", "abc123"), "downloaded_file", True) in rels
    # the carved file's json-safe evidence survived on its event
    scan_event = next(e for e in detail["events"] if e["event_type"] == "PORT_SCAN")
    assert sorted(scan_event["evidence"]["ports"]) == [22, 80]
    # response plan (Phase 7): the advisory actions are persisted as an append-only audit
    acts = {(a["action_kind"], a["target"], a["level"]) for a in detail["response_actions"]}
    assert ("block_ip", "45.33.32.156", "L2") in acts        # external scan source
    assert ("reset_credential", "admin", "L3") in acts       # exposed credential
    ipact = next(a for a in detail["response_actions"] if a["action_kind"] == "block_ip")
    assert ipact["commands"]["nftables"] and ipact["reversible"] is True


def test_a_partial_download_persists_its_status(tmp_path):
    """A download short of its declared Content-Length round-trips as PARTIAL, so the
    evidence store records honestly that the capture did not hold the whole file."""
    eng = make_engine(str(tmp_path / "partial.db"))
    result, events, chains, risk = _synthetic()
    result.file_transfers["files"][0]["declared_length"] = 999_999
    result.file_transfers["files"][0]["size"] = 4096        # far short of declared
    aid = repository.persist_analysis(result, events, chains, risk,
                                      source_filename="attack.pcap", engine=eng)
    detail = repository.get_analysis(aid, engine=eng)
    assert detail["files"][0]["reconstruction_status"] == "PARTIAL"
    assert detail["reconstruction"]["counts"]["PARTIAL"] == 1
    assert detail["reconstruction"]["counts"]["COMPLETE"] == 0


def test_get_analysis_missing_returns_none(tmp_path):
    eng = make_engine(str(tmp_path / "empty.db"))
    migrate(eng)
    assert repository.get_analysis("does-not-exist", engine=eng) is None


def test_real_pipeline_objects_round_trip(pipeline, tmp_path):
    """Live DetectionEvent/AttackChain objects persist and read back cleanly."""
    eng = make_engine(str(tmp_path / "pipe.db"))
    p = pipeline
    aid = repository.persist_analysis(p["result"], p["events"], p["chains"], p["risk"],
                                      source_filename="attack.pcap", engine=eng)
    detail = repository.get_analysis(aid, engine=eng)
    assert detail["event_count"] == len(p["events"])
    assert len(detail["events"]) == len(p["events"])
    assert len(detail["chains"]) == len(p["chains"])
    assert any(en["entity_type"] == "ip" for en in detail["entities"])
