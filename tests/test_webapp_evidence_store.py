"""
The 3.0 evidence-store read endpoints (``/api/evidence-store/...``).

The additive persist-on-analyse hook in ``_build_result_data`` is exercised by
the existing analyse-flow tests; here the store is seeded directly through the
same public ``persist_analysis`` entry point (sharing the per-test database the
``isolate_evidence_store`` guard provides) so the read endpoints can be checked.
"""

from __future__ import annotations

import types

import pytest
from fastapi.testclient import TestClient

from packetiq.correlation.models import AttackChain, MitreTechnique
from packetiq.detection.models import DetectionEvent, EventType, Severity
from packetiq.persistence import persist_analysis
from packetiq.webapp import create_app


@pytest.fixture()
def client():
    with TestClient(create_app()) as c:
        yield c


def _seed() -> str:
    e1 = DetectionEvent(EventType.PORT_SCAN, Severity.HIGH, "45.33.32.156", "vertical scan",
                        dst_ip="192.168.1.50", dst_port=22, protocol="tcp", timestamp=1.0,
                        packet_count=5, confidence=0.9, evidence={"ports": {22}})
    chain = AttackChain(name="Recon", severity=Severity.HIGH, confidence=0.6)
    chain.attacker_ips = {"45.33.32.156"}
    chain.events = [e1]
    chain.mitre_techniques = [MitreTechnique("TA0043", "Recon", "T1046", "Service Discovery")]
    chain.kill_chain_phases = ["Reconnaissance"]
    result = types.SimpleNamespace(total_packets=10, total_bytes=100, capture_start=1.0,
                                   capture_end=2.0, file_transfers={"files": [], "skipped_flows": []})
    risk = types.SimpleNamespace(score=50, tier="HIGH", top_sources=["45.33.32.156"])
    return persist_analysis(result, [e1], [chain], risk, source_filename="seed.pcap")


def test_list_endpoint_returns_persisted_analyses(client):
    aid = _seed()
    resp = client.get("/api/evidence-store/analyses")
    assert resp.status_code == 200
    rows = resp.json()["analyses"]
    assert any(a["id"] == aid and a["source_filename"] == "seed.pcap" for a in rows)


def test_detail_endpoint_returns_events_and_chains(client):
    aid = _seed()
    resp = client.get(f"/api/evidence-store/analyses/{aid}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == aid
    assert len(data["events"]) == 1 and len(data["chains"]) == 1
    assert data["chains"][0]["event_ids"] == [data["events"][0]["id"]]
    assert data["entities"]  # observed IPs recorded
    # the detail is self-describing about reconstruction fidelity (no files in this seed)
    assert data["reconstruction"]["counts"] == {
        "COMPLETE": 0, "PARTIAL": 0, "ENCRYPTED": 0, "UNSUPPORTED": 0, "FAILED": 0}


def test_detail_endpoint_404_for_unknown_id(client):
    resp = client.get("/api/evidence-store/analyses/does-not-exist")
    assert resp.status_code == 404
