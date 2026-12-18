"""Authorised TLS decryption (PacketIQ 3.0, Phase 6).

The subprocess seam is the one place PacketIQ shells out to tshark, so these drive
the decryptor with a **fake runner** that returns canned ``-T fields`` output — the
suite never needs tshark installed and never spawns a process. One extra test runs
the *real* tshark against a vendored, genuinely-encrypted fixture, but only when
tshark is present (it is skipped in CI); every line it touches is already covered by
the fake-runner tests, so coverage never depends on it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import keyring.errors
import pytest

from packetiq.tlsdecrypt import decrypt_capture, keystore, to_payload
from packetiq.tlsdecrypt import keylog as keylog_mod
from packetiq.tlsdecrypt import tshark as tshark_mod
from packetiq.tlsdecrypt.models import DecryptedFlow, HttpExchange, TlsDecryptionResult

_FIXTURES = Path(__file__).parent / "fixtures"

# A minimal-but-valid TLS 1.3 keylog (synthetic hex; enough to parse as "has secrets").
_KEYLOG = (
    "# a comment\n"
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET aa bb\n"
    "SERVER_HANDSHAKE_TRAFFIC_SECRET aa cc\n"
    "CLIENT_TRAFFIC_SECRET_0 aa dd\n"
    "SERVER_TRAFFIC_SECRET_0 aa ee\n"
    "EXPORTER_SECRET aa ff\n"
)


def _write(tmp_path, text, name="keylog.txt") -> str:
    path = tmp_path / name
    path.write_text(text)
    return str(path)


def _runner(*, client_hello=None, server_hello=None, http=None,
            version="TShark (Wireshark) 4.6.7 (v4.6.7)"):
    """A fake tshark that dispatches on the display filter in the argv."""
    def run(argv, timeout):
        if "-v" in argv:
            return 0, version + "\n", ""
        flt = argv[argv.index("-Y") + 1]
        out = {"tls.handshake.type==1": client_hello,
               "tls.handshake.type==2": server_hello,
               "http.request || http.response": http}.get(flt) or []
        return 0, "".join(line + "\n" for line in out), ""
    return run


# ── keylog parsing ──────────────────────────────────────────────────────────────
def test_keylog_counts_valid_lines_and_skips_the_rest():
    info = keylog_mod.parse_keylog(
        "# comment\n\n"
        "CLIENT_RANDOM aa bb\n"
        "CLIENT_RANDOM aa cc\n"              # same client-random, different secret
        "SERVER_TRAFFIC_SECRET_0 dd ee\n"
        "BOGUS_LABEL aa bb\n"                # unknown label -> skipped
        "CLIENT_RANDOM zz bb\n"              # non-hex -> skipped
        "CLIENT_RANDOM only-two-parts\n")    # wrong arity -> skipped
    assert info.labels == {"CLIENT_RANDOM": 2, "SERVER_TRAFFIC_SECRET_0": 1}
    assert info.secrets == 3
    assert info.client_randoms == 2          # aa and dd


def test_keylog_empty_has_no_secrets():
    assert keylog_mod.parse_keylog("# only a comment\n").secrets == 0


# ── the tshark seam ─────────────────────────────────────────────────────────────
def test_locate_prefers_an_executable_override(tmp_path, monkeypatch):
    exe = tmp_path / "my-tshark"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setenv(tshark_mod.TSHARK_ENV, str(exe))
    assert tshark_mod.locate() == str(exe)


def test_locate_override_name_falls_back_to_which(monkeypatch):
    monkeypatch.setenv(tshark_mod.TSHARK_ENV, "weird-name")
    monkeypatch.setattr(tshark_mod.shutil, "which",
                        lambda name: "/usr/bin/" + name if name == "weird-name" else None)
    assert tshark_mod.locate() == "/usr/bin/weird-name"


def test_locate_without_override_uses_path(monkeypatch):
    monkeypatch.delenv(tshark_mod.TSHARK_ENV, raising=False)
    monkeypatch.setattr(tshark_mod.shutil, "which",
                        lambda name: "/usr/bin/tshark" if name == "tshark" else None)
    assert tshark_mod.locate() == "/usr/bin/tshark"
    monkeypatch.setattr(tshark_mod.shutil, "which", lambda name: None)
    assert tshark_mod.locate() is None


def test_run_wraps_subprocess(monkeypatch):
    class _Proc:
        returncode, stdout, stderr = 0, "out", "err"

    monkeypatch.setattr(tshark_mod.subprocess, "run", lambda *a, **k: _Proc())
    assert tshark_mod._run(["tshark", "-v"], 5) == (0, "out", "err")


def test_version_reads_first_line_or_degrades():
    assert tshark_mod.version("x", runner=lambda a, t: (0, "TShark 4.6.7\nmore\n", "")) == "TShark 4.6.7"
    assert tshark_mod.version("x", runner=lambda a, t: (1, "x", "")) == ""          # non-zero
    assert tshark_mod.version("x", runner=lambda a, t: (0, "", "")) == ""           # empty

    def boom(argv, timeout):
        raise OSError("no such binary")
    assert tshark_mod.version("x", runner=boom) == ""


def test_fields_builds_argv_and_degrades():
    seen = {}

    def ok(argv, timeout):
        seen["argv"] = argv
        return 0, "a\tb\n\nc\td\n", ""   # a blank line is dropped

    rows = tshark_mod.fields("TS", "cap.pcap", "http", ["tcp.stream", "x"],
                             keylog="k.txt", runner=ok)
    assert rows == [["a", "b"], ["c", "d"]]
    assert seen["argv"][:3] == ["TS", "-r", "cap.pcap"]
    assert "-o" in seen["argv"] and "tls.keylog_file:k.txt" in seen["argv"]

    assert tshark_mod.fields("TS", "c", "http", ["x"], runner=lambda a, t: (1, "", "")) == []

    def boom(argv, timeout):
        raise subprocess.SubprocessError("spawn failed")
    assert tshark_mod.fields("TS", "c", "http", ["x"], runner=boom) == []


# ── the decryptor, driven by the fake runner ────────────────────────────────────
def test_decrypt_ok(tmp_path):
    runner = _runner(
        client_hello=["0\texample.test"],
        server_hello=["0\t0x0303\t0x0304\t0x1302"],
        http=["0\tGET\t/secret\texample.test\t\t", "0\t\t/secret\t\t200\ttext/plain"])
    result = decrypt_capture("cap.pcap", _write(tmp_path, _KEYLOG),
                             tshark_path="TS", runner=runner)
    assert result.status == "ok"
    assert result.secrets_loaded == 5
    flow = result.flows[0]
    assert flow.sni == "example.test" and flow.tls_version == "TLS 1.3"
    assert flow.cipher == "TLS_AES_256_GCM_SHA384" and flow.decrypted
    kinds = {(e.kind, e.method or e.status) for e in flow.exchanges}
    assert ("request", "GET") in kinds and ("response", "200") in kinds
    payload = to_payload(result)
    assert payload["stats"] == {"tls_flows": 1, "decrypted_flows": 1, "http_exchanges": 2}


def test_decrypt_unreadable_keylog_is_an_error():
    result = decrypt_capture("cap.pcap", "/no/such/keylog", tshark_path="TS",
                             runner=_runner())
    assert result.status == "error" and "keylog" in result.detail


def test_decrypt_no_usable_secrets(tmp_path):
    result = decrypt_capture("cap.pcap", _write(tmp_path, "# nothing\n"),
                             tshark_path="TS", runner=_runner())
    assert result.status == "no_keys"


def test_decrypt_without_tshark(tmp_path, monkeypatch):
    monkeypatch.setattr(tshark_mod, "locate", lambda: None)
    result = decrypt_capture("cap.pcap", _write(tmp_path, _KEYLOG))
    assert result.status == "tshark_unavailable"
    assert result.secrets_loaded == 5                 # the keylog still parsed


def test_decrypt_no_tls_in_capture(tmp_path):
    result = decrypt_capture("cap.pcap", _write(tmp_path, _KEYLOG),
                             tshark_path="TS", runner=_runner())  # no handshakes
    assert result.status == "no_tls"


def test_decrypt_tls_present_but_no_match(tmp_path):
    runner = _runner(client_hello=["0\tapi.test"], server_hello=["0\t0x0303\t\t0x009c"])
    result = decrypt_capture("cap.pcap", _write(tmp_path, _KEYLOG),
                             tshark_path="TS", runner=runner)
    assert result.status == "no_match"
    assert result.flows[0].tls_version == "TLS 1.2"   # legacy field, no supported_version
    assert result.flows[0].cipher == "0x009c"         # not a 1.3 suite -> hex kept


def test_decrypt_ignores_bad_streams_and_plain_http(tmp_path):
    runner = _runner(
        client_hello=["notanint\tx.test", "2\tgood.test"],   # first row skipped
        server_hello=["bad\t0x0303\t0x0304\t0x1301",         # bad stream -> skipped
                      "2\t0x0303\t0x0304\t0x1301"],
        http=["2\tGET\t/\tgood.test\t\t", "9\tGET\t/plain\tcleartext\t\t"])  # stream 9 not TLS
    result = decrypt_capture("cap.pcap", _write(tmp_path, _KEYLOG),
                             tshark_path="TS", runner=runner)
    assert [f.stream for f in result.flows] == [2]     # only the TLS stream
    assert result.flows[0].cipher == "TLS_AES_128_GCM_SHA256"


# ── OS-backed keylog store ──────────────────────────────────────────────────────
def test_keystore_store_list_load_remove(tmp_path, monkeypatch):
    monkeypatch.setenv("PACKETIQ_TLS_KEYLOG_INDEX", str(tmp_path / "idx.json"))
    vault: dict = {}
    monkeypatch.setattr(keystore.keyring, "set_password",
                        lambda s, n, v: vault.__setitem__((s, n), v))
    monkeypatch.setattr(keystore.keyring, "get_password", lambda s, n: vault.get((s, n)))

    def _delete(service, name):
        if (service, name) not in vault:
            raise keyring.errors.PasswordDeleteError("absent")   # what a real backend does
        del vault[(service, name)]
    monkeypatch.setattr(keystore.keyring, "delete_password", _delete)

    keystore.store("prod", _KEYLOG)
    keystore.store("prod", _KEYLOG)        # idempotent on the index
    keystore.store("staging", _KEYLOG)
    assert keystore.names() == ["prod", "staging"]
    assert keystore.load("prod") == _KEYLOG
    assert keystore.remove("prod") is True
    assert keystore.names() == ["staging"]
    assert keystore.remove("prod") is False   # already gone


def test_keystore_load_swallows_keyring_error(monkeypatch):
    def boom(service, name):
        raise keyring.errors.KeyringError("locked")
    monkeypatch.setattr(keystore.keyring, "get_password", boom)
    assert keystore.load("x") is None


def test_keystore_remove_suppresses_delete_error(tmp_path, monkeypatch):
    monkeypatch.setenv("PACKETIQ_TLS_KEYLOG_INDEX", str(tmp_path / "idx.json"))
    (tmp_path / "idx.json").write_text('["kept"]')

    def boom(service, name):
        raise keyring.errors.PasswordDeleteError("no backend")
    monkeypatch.setattr(keystore.keyring, "delete_password", boom)
    assert keystore.remove("kept") is True     # index still updated despite the error
    assert keystore.names() == []


def test_keystore_index_tolerates_corruption(tmp_path, monkeypatch):
    idx = tmp_path / "idx.json"
    monkeypatch.setenv("PACKETIQ_TLS_KEYLOG_INDEX", str(idx))
    idx.write_text("{not json")
    assert keystore.names() == []              # unreadable -> empty
    idx.write_text('{"a": 1}')                 # valid json, wrong shape
    assert keystore.names() == []


def test_keystore_default_index_path(monkeypatch):
    monkeypatch.delenv("PACKETIQ_TLS_KEYLOG_INDEX", raising=False)
    assert keystore._index_path().endswith(os.path.join(".packetiq", "tls_keylogs.json"))


def test_materialized_writes_then_deletes():
    seen = {}
    with keystore.materialized("secret-bytes") as path:
        seen["path"] = path
        assert Path(path).read_text() == "secret-bytes"
    assert not Path(seen["path"]).exists()     # gone after the block


# ── models round-trip ───────────────────────────────────────────────────────────
def test_to_payload_shapes_flows_and_stats():
    result = TlsDecryptionResult(
        status="ok", secrets_loaded=2,
        flows=[DecryptedFlow(stream=0, decrypted=True,
                             exchanges=[HttpExchange(stream=0, kind="request", method="GET")]),
               DecryptedFlow(stream=1, decrypted=False)])
    payload = to_payload(result)
    assert payload["stats"] == {"tls_flows": 2, "decrypted_flows": 1, "http_exchanges": 1}
    assert payload["flows"][0]["exchanges"][0]["method"] == "GET"


# ── real tshark, when present (skipped in CI; coverage never depends on it) ──────
@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark (Wireshark) not installed")
def test_real_tshark_decrypts_the_vendored_fixture():
    result = decrypt_capture(str(_FIXTURES / "tls_http.pcap"),
                             str(_FIXTURES / "tls_http.keylog"))
    assert result.status == "ok"
    assert result.flows[0].sni == "example.test"
    assert result.flows[0].tls_version == "TLS 1.3"
    exchanges = result.flows[0].exchanges
    assert any(e.kind == "request" and e.uri == "/secret" for e in exchanges)
    assert any(e.kind == "response" and e.status == "200" for e in exchanges)
