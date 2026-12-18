"""The opt-in web threat-intel endpoint (`POST /api/threat-intel/{job}`).

It runs the aggregator over a finished job's serialised result and folds the payload
back into the job so the copilot and the Threat-intel panel can read it. These tests
drive the offline path only (no API keys configured -> bundled feeds only), so nothing
leaves the machine; `keyvault.get_key` is stubbed to None to keep the real OS keyring
out of it.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from packetiq.threatintel import aggregator
from packetiq.webapp import app as webapp
from packetiq.webapp import create_app


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("PACKETIQ_DB", str(tmp_path / "gui.db"))
    monkeypatch.setenv("PACKETIQ_TI_CACHE", str(tmp_path / "ti.db"))
    monkeypatch.setattr(aggregator.keyvault, "get_key", lambda name: None)
    with TestClient(create_app()) as c:
        yield c


def _seed(result: dict) -> str:
    job = "ti-" + uuid.uuid4().hex
    webapp._jobs[job] = {"status": "complete", "result": result, "filename": "x.pcap"}
    return job


def test_threat_intel_endpoint_runs_offline_and_feeds_the_copilot(client):
    result = {
        "file_transfers": {"files": [{"sha256": "ab" * 32}]},
        "external_ips": ["8.8.8.8"],
        "dns_resolutions": {"8.8.8.8": ["dns.google"]},
    }
    job = _seed(result)
    try:
        r = client.post(f"/api/threat-intel/{job}")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["providers_used"] == ["local-feeds"]
        assert body["stats"]["indicators"] == 3            # hash + ip + domain
        assert "virustotal" in body["providers_skipped"]

        # The payload is folded back into the job and reaches the copilot context.
        assert webapp._jobs[job]["result"]["threat_intel"] == body
        ctx = webapp._build_chat_context(webapp._jobs[job]["result"])
        assert "THREAT INTELLIGENCE" in ctx
    finally:
        webapp._jobs.pop(job, None)


def test_threat_intel_endpoint_is_idempotent(client):
    precomputed = {"indicators": [], "providers_used": ["local-feeds"],
                   "providers_skipped": {}, "stats": {"indicators": 0, "flagged": 0}}
    job = _seed({"threat_intel": precomputed, "external_ips": ["1.1.1.1"]})
    try:
        r = client.post(f"/api/threat-intel/{job}")
        assert r.status_code == 200
        assert r.json() is not None and r.json()["providers_used"] == ["local-feeds"]
    finally:
        webapp._jobs.pop(job, None)


def test_threat_intel_endpoint_unknown_job_is_404(client):
    assert client.post("/api/threat-intel/does-not-exist").status_code == 404
