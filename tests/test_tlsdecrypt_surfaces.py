"""The TLS-decryption feature on its surfaces: the shared formatter, the CLI panel +
apply step + `tls-keys` group, the CLI copilot context section, and the web endpoint +
copilot context. The decryptor and keystore themselves are covered in
``test_tlsdecrypt.py``; these pin the wiring, with the external tshark call stubbed so
nothing here spawns a process.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from types import SimpleNamespace

import keyring.errors
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import packetiq.tlsdecrypt as td_pkg
from packetiq import cli
from packetiq.copilot.context_builder import _tls_decryption
from packetiq.copilot.tls_decrypt import tls_decrypt_lines, tls_decrypt_section
from packetiq.tlsdecrypt.models import DecryptedFlow, HttpExchange, TlsDecryptionResult
from packetiq.webapp import app as webapp
from packetiq.webapp import create_app

_FIXTURES = Path(__file__).parent / "fixtures"


def _ok_payload():
    return td_pkg.to_payload(TlsDecryptionResult(
        status="ok", tshark_version="TShark 4.6.7", secrets_loaded=5,
        flows=[DecryptedFlow(stream=0, sni="example.test", tls_version="TLS 1.3",
                             cipher="TLS_AES_256_GCM_SHA384", decrypted=True,
                             exchanges=[HttpExchange(stream=0, kind="request", method="GET",
                                                     uri="/secret", host="example.test"),
                                        HttpExchange(stream=0, kind="response", status="200",
                                                     content_type="text/plain", uri="/secret")])]))


# ── shared formatter ────────────────────────────────────────────────────────────
def test_formatter_blank_without_a_run():
    assert tls_decrypt_lines(None) == []
    assert tls_decrypt_lines({}) == []
    assert tls_decrypt_section({}) == ""


def test_formatter_ok_lists_each_flow():
    lines = tls_decrypt_lines(_ok_payload())
    assert lines[0].startswith("Decrypted 1 of 1 TLS flow(s) using 5 secret(s)")
    assert "flow 0 example.test [TLS 1.3, TLS_AES_256_GCM_SHA384]: " in lines[1]
    assert "GET /secret Host: example.test" in lines[1] and "-> 200 text/plain" in lines[1]
    section = tls_decrypt_section(_ok_payload())
    assert section.startswith("=== DECRYPTED TLS (opt-in, authorised) ===")


def test_formatter_flow_without_sni_or_meta():
    payload = td_pkg.to_payload(TlsDecryptionResult(
        status="ok", secrets_loaded=1,
        flows=[DecryptedFlow(stream=2, decrypted=True,
                             exchanges=[HttpExchange(stream=2, kind="request", method="GET", uri="/")])]))
    line = tls_decrypt_lines(payload)[1]
    assert line == "flow 2 no SNI: GET /"          # no [meta] block, no Host


def test_formatter_caps_the_flow_list():
    flows = [DecryptedFlow(stream=i, sni=f"h{i}", decrypted=True,
                           exchanges=[HttpExchange(stream=i, kind="response", status="200")])
             for i in range(13)]
    lines = tls_decrypt_lines(td_pkg.to_payload(
        TlsDecryptionResult(status="ok", flows=flows)))
    assert sum(1 for line in lines if line.startswith("flow ")) == 12
    assert any(line.startswith("... and 1 more") for line in lines)


@pytest.mark.parametrize("status,needle", [
    ("no_keys", "no usable TLS secrets"),
    ("no_tls", "No TLS handshakes"),
    ("no_match", "does not match this capture"),
    ("tshark_unavailable", "tshark (Wireshark) is not installed"),
])
def test_formatter_states_each_non_success(status, needle):
    lines = tls_decrypt_lines({"status": status, "stats": {}, "flows": []})
    assert len(lines) == 1 and needle in lines[0]


def test_formatter_error_uses_the_detail():
    assert tls_decrypt_lines({"status": "error", "detail": "boom"}) == ["boom"]


# ── CLI apply + panel ─────────────────────────────────────────────────────────
def test_apply_tls_decryption_is_a_noop_without_a_keylog():
    result = SimpleNamespace(tls_decryption={})
    cli._apply_tls_decryption(result, "cap.pcap", None, None)
    assert result.tls_decryption == {}


def test_apply_tls_decryption_rejects_both_sources():
    result = SimpleNamespace(tls_decryption={})
    cli._apply_tls_decryption(result, "cap.pcap", "k.txt", "stored")
    assert result.tls_decryption["status"] == "error"
    assert "not both" in result.tls_decryption["detail"]


def test_apply_tls_decryption_with_a_keylog_file(monkeypatch):
    monkeypatch.setattr(td_pkg, "decrypt_capture",
                        lambda pcap, keylog: TlsDecryptionResult(status="ok", secrets_loaded=2))
    result = SimpleNamespace(tls_decryption={})
    cli._apply_tls_decryption(result, "cap.pcap", "k.txt", None)
    assert result.tls_decryption["status"] == "ok"


def test_apply_tls_decryption_with_a_stored_name(monkeypatch):
    monkeypatch.setattr(td_pkg.keystore, "load", lambda name: "CLIENT_RANDOM aa bb\n")
    captured = {}

    def fake(pcap, keylog_path):
        captured["path"] = keylog_path
        return TlsDecryptionResult(status="ok")
    monkeypatch.setattr(td_pkg, "decrypt_capture", fake)
    result = SimpleNamespace(tls_decryption={})
    cli._apply_tls_decryption(result, "cap.pcap", None, "prod")
    assert result.tls_decryption["status"] == "ok"
    assert not Path(captured["path"]).exists()        # the materialised keylog was cleaned up


def test_apply_tls_decryption_unknown_stored_name(monkeypatch):
    monkeypatch.setattr(td_pkg.keystore, "load", lambda name: None)
    result = SimpleNamespace(tls_decryption={})
    cli._apply_tls_decryption(result, "cap.pcap", None, "nope")
    assert result.tls_decryption["status"] == "error"
    assert "no stored keylog named 'nope'" in result.tls_decryption["detail"]


def test_print_tls_decryption_panel():
    with cli.ui.console.capture() as cap:
        cli._print_tls_decryption({})
    assert cap.get() == ""
    with cli.ui.console.capture() as cap:
        cli._print_tls_decryption(_ok_payload())
    out = cap.get()
    assert "TLS DECRYPTION" in out and "example.test" in out


# ── CLI tls-keys group ────────────────────────────────────────────────────────
def test_tls_keys_list(monkeypatch):
    runner = CliRunner()
    monkeypatch.setattr("packetiq.tlsdecrypt.keystore.names", lambda: [])
    assert "No TLS keylogs stored" in runner.invoke(cli.main, ["tls-keys", "list"]).output
    monkeypatch.setattr("packetiq.tlsdecrypt.keystore.names", lambda: ["prod", "staging"])
    out = runner.invoke(cli.main, ["tls-keys", "list"]).output
    assert "prod" in out and "staging" in out


def test_tls_keys_set_stores_a_valid_keylog(tmp_path, monkeypatch):
    kfile = tmp_path / "k.keylog"
    kfile.write_text("CLIENT_RANDOM aa bb\n")
    stored = {}
    monkeypatch.setattr("packetiq.tlsdecrypt.keystore.store",
                        lambda name, text: stored.update(name=name, text=text))
    out = CliRunner().invoke(cli.main, ["tls-keys", "set", "prod", "--file", str(kfile)]).output
    assert "Stored keylog 'prod'" in out and stored["name"] == "prod"


def test_tls_keys_set_rejects_a_keylog_with_no_secrets(tmp_path, monkeypatch):
    kfile = tmp_path / "empty.keylog"
    kfile.write_text("# nothing useful\n")
    monkeypatch.setattr("packetiq.tlsdecrypt.keystore.store",
                        lambda name, text: (_ for _ in ()).throw(AssertionError("must not store")))
    out = CliRunner().invoke(cli.main, ["tls-keys", "set", "x", "--file", str(kfile)]).output
    assert "no usable TLS secrets" in out


def test_tls_keys_set_reports_a_keyring_failure(tmp_path, monkeypatch):
    kfile = tmp_path / "k.keylog"
    kfile.write_text("CLIENT_RANDOM aa bb\n")

    def boom(name, text):
        raise keyring.errors.KeyringError("too big")
    monkeypatch.setattr("packetiq.tlsdecrypt.keystore.store", boom)
    out = CliRunner().invoke(cli.main, ["tls-keys", "set", "big", "--file", str(kfile)]).output
    assert "Could not store the keylog" in out


def test_tls_keys_remove(monkeypatch):
    runner = CliRunner()
    monkeypatch.setattr("packetiq.tlsdecrypt.keystore.remove", lambda name: True)
    assert "Removed stored keylog 'prod'" in runner.invoke(cli.main, ["tls-keys", "remove", "prod"]).output
    monkeypatch.setattr("packetiq.tlsdecrypt.keystore.remove", lambda name: False)
    assert "No stored keylog named 'gone'" in runner.invoke(cli.main, ["tls-keys", "remove", "gone"]).output


# ── CLI copilot context section ──────────────────────────────────────────────
def test_context_builder_tls_decryption_section():
    assert "DECRYPTED TLS" in _tls_decryption(SimpleNamespace(tls_decryption=_ok_payload()))
    assert _tls_decryption(SimpleNamespace(tls_decryption={})) == ""


# ── web endpoint + copilot context ───────────────────────────────────────────
@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PACKETIQ_DB", str(tmp_path / "gui.db"))
    with TestClient(create_app()) as c:
        yield c


def _seed(pcap_path="x.pcap", **extra) -> str:
    job = "td-" + uuid.uuid4().hex
    webapp._jobs[job] = {"status": "complete", "result": {"total_packets": 0},
                         "pcap_path": pcap_path, **extra}
    return job


def test_decrypt_tls_endpoint_decrypts_and_feeds_the_copilot(client, monkeypatch):
    monkeypatch.setattr(td_pkg, "decrypt_capture", lambda pcap, keylog: TlsDecryptionResult(
        status="ok", secrets_loaded=2,
        flows=[DecryptedFlow(stream=0, sni="x.test", decrypted=True,
                             exchanges=[HttpExchange(stream=0, kind="request", method="GET", uri="/")])]))
    job = _seed(pcap_path=str(_FIXTURES / "tls_http.pcap"))
    try:
        r = client.post(f"/api/decrypt-tls/{job}",
                        files={"keylog": ("k.keylog", b"CLIENT_RANDOM aa bb\n", "text/plain")})
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "ok"
        assert webapp._jobs[job]["result"]["tls_decryption"]["status"] == "ok"
        assert "DECRYPTED TLS" in webapp._build_chat_context(webapp._jobs[job]["result"])
    finally:
        webapp._jobs.pop(job, None)


def test_decrypt_tls_endpoint_with_a_stored_name(client, monkeypatch):
    monkeypatch.setattr(td_pkg.keystore, "load", lambda name: "CLIENT_RANDOM aa bb\n")
    monkeypatch.setattr(td_pkg, "decrypt_capture",
                        lambda pcap, keylog: TlsDecryptionResult(status="no_match", secrets_loaded=1))
    job = _seed(pcap_path=str(_FIXTURES / "tls_http.pcap"))
    try:
        r = client.post(f"/api/decrypt-tls/{job}", data={"keylog_name": "prod"})
        assert r.status_code == 200 and r.json()["status"] == "no_match"
    finally:
        webapp._jobs.pop(job, None)


def test_decrypt_tls_endpoint_unknown_stored_name(client, monkeypatch):
    monkeypatch.setattr(td_pkg.keystore, "load", lambda name: None)
    job = _seed(pcap_path=str(_FIXTURES / "tls_http.pcap"))
    try:
        r = client.post(f"/api/decrypt-tls/{job}", data={"keylog_name": "missing"})
        assert r.status_code == 200 and r.json()["status"] == "error"
        assert "missing" in r.json()["detail"]
    finally:
        webapp._jobs.pop(job, None)


def test_decrypt_tls_endpoint_notes_multiple_captures(client, monkeypatch):
    monkeypatch.setattr(td_pkg, "decrypt_capture",
                        lambda pcap, keylog: TlsDecryptionResult(status="ok"))
    fixture = str(_FIXTURES / "tls_http.pcap")
    job = _seed(pcap_paths=[fixture, fixture], pcap_path=fixture)
    try:
        r = client.post(f"/api/decrypt-tls/{job}",
                        files={"keylog": ("k.keylog", b"CLIENT_RANDOM aa bb\n", "text/plain")})
        assert r.status_code == 200
        assert "first of 2 captures" in r.json()["detail"]
    finally:
        webapp._jobs.pop(job, None)


def test_decrypt_tls_endpoint_rejects_an_oversize_keylog(client, monkeypatch):
    monkeypatch.setattr(webapp, "_MAX_KEYLOG_BYTES", 10)
    job = _seed(pcap_path=str(_FIXTURES / "tls_http.pcap"))
    try:
        r = client.post(f"/api/decrypt-tls/{job}",
                        files={"keylog": ("k.keylog", b"x" * 50, "text/plain")})
        assert r.status_code == 413
    finally:
        webapp._jobs.pop(job, None)


def test_decrypt_tls_endpoint_needs_a_keylog(client):
    job = _seed(pcap_path=str(_FIXTURES / "tls_http.pcap"))
    try:
        assert client.post(f"/api/decrypt-tls/{job}").status_code == 400
    finally:
        webapp._jobs.pop(job, None)


def test_decrypt_tls_endpoint_missing_pcap_is_410(client):
    job = _seed(pcap_path="/no/such/file.pcap")
    try:
        r = client.post(f"/api/decrypt-tls/{job}",
                        files={"keylog": ("k.keylog", b"CLIENT_RANDOM aa bb\n", "text/plain")})
        assert r.status_code == 410
    finally:
        webapp._jobs.pop(job, None)


def test_decrypt_tls_endpoint_unknown_job_is_404(client):
    r = client.post("/api/decrypt-tls/does-not-exist",
                    files={"keylog": ("k.keylog", b"x\n", "text/plain")})
    assert r.status_code == 404
