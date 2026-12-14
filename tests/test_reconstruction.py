"""Reconstruction engine (PacketIQ 3.0 PRE v1).

The status is a statement about the evidence on the wire, so every branch here is
driven from a concrete signal: a declared Content-Length vs the bytes carved, the
per-flow cap, TLS record bytes, a truncated reassembly. No status is ever guessed.
"""

from __future__ import annotations

import base64

from packetiq.reconstruction import (
    ReconstructionStatus,
    build_reconstruction,
    classify_file,
    classify_stream,
)


# ── the taxonomy ────────────────────────────────────────────────────────────
def test_the_status_values_are_the_stable_stored_strings():
    assert {s.value for s in ReconstructionStatus} == {
        "COMPLETE", "PARTIAL", "ENCRYPTED", "UNSUPPORTED", "FAILED"}


def test_a_status_renders_as_its_bare_value():
    # str(status) must be "COMPLETE", not "ReconstructionStatus.COMPLETE", because the
    # bare value is what the DB column and the JSON surfaces carry.
    assert str(ReconstructionStatus.COMPLETE) == "COMPLETE"
    assert f"{ReconstructionStatus.PARTIAL}" == "PARTIAL"


# ── classify_file ───────────────────────────────────────────────────────────
def test_a_download_matching_its_declared_length_is_complete():
    assert classify_file({"declared_length": 204, "size": 204}) is ReconstructionStatus.COMPLETE


def test_a_download_shorter_than_its_declared_length_is_partial():
    assert classify_file({"declared_length": 999, "size": 204}) is ReconstructionStatus.PARTIAL


def test_a_capped_download_with_no_declared_length_is_partial():
    assert classify_file({"size": 40, "capped": True}) is ReconstructionStatus.PARTIAL


def test_an_uncapped_download_with_no_declared_length_is_complete():
    assert classify_file({"size": 40}) is ReconstructionStatus.COMPLETE


def test_classify_file_tolerates_a_missing_size():
    assert classify_file({}) is ReconstructionStatus.COMPLETE


# ── classify_stream ─────────────────────────────────────────────────────────
def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _stream(data: bytes, **extra) -> dict:
    return {"chunks": [{"dir": "c2s", "b64": _b64(data)}], **extra}


def test_a_tls_conversation_is_encrypted():
    # A TLS record: handshake content type (0x16) + version 0x03 0x01.
    view = _stream(bytes([0x16, 0x03, 0x01, 0x00, 0x05]))
    assert classify_stream(view) is ReconstructionStatus.ENCRYPTED


def test_encryption_wins_over_truncation():
    view = _stream(bytes([0x17, 0x03, 0x03, 0xAA]), truncated=True)
    assert classify_stream(view) is ReconstructionStatus.ENCRYPTED


def test_a_truncated_cleartext_stream_is_partial():
    view = _stream(b"GET / HTTP/1.1\r\n", truncated=True)
    assert classify_stream(view) is ReconstructionStatus.PARTIAL


def test_a_whole_cleartext_stream_is_complete():
    assert classify_stream(_stream(b"hello there")) is ReconstructionStatus.COMPLETE


def test_a_stream_with_no_chunks_failed():
    assert classify_stream({"chunks": []}) is ReconstructionStatus.FAILED


def test_an_empty_view_failed():
    assert classify_stream(None) is ReconstructionStatus.FAILED


def test_malformed_base64_is_not_called_encrypted():
    # A single stray character is invalid base64 (b64decode raises); the stream must
    # not be mislabelled — it falls through to the cleartext verdict.
    assert classify_stream({"chunks": [{"b64": "A"}]}) is ReconstructionStatus.COMPLETE


def test_a_short_first_chunk_is_not_encrypted():
    assert classify_stream(_stream(b"\x16")) is ReconstructionStatus.COMPLETE


def test_looks_encrypted_handles_an_empty_chunk_list():
    # classify_stream guards empty chunks (→ FAILED) before calling this, but the
    # helper must stand on its own: no chunks means nothing to call encrypted.
    from packetiq.reconstruction.engine import _looks_encrypted
    assert _looks_encrypted({"chunks": []}) is False


# ── build_reconstruction ────────────────────────────────────────────────────
def test_build_reconstruction_classifies_and_counts():
    summary = build_reconstruction({
        "files": [
            {"declared_length": 10, "size": 4, "sha256": "aa", "name": "a.bin",
             "file_type": "PE", "server": "1.1.1.1", "client": "2.2.2.2"},
            {"size": 9, "sha256": "bb"},
        ],
        "unidentified": 2,
        "skipped_flows": 3,
    })
    assert summary["counts"]["PARTIAL"] == 1
    assert summary["counts"]["COMPLETE"] == 1
    assert summary["counts"]["UNSUPPORTED"] == 2
    assert summary["unsupported_streams"] == 2
    assert summary["skipped_flows"] == 3
    assert [o["status"] for o in summary["objects"]] == ["PARTIAL", "COMPLETE"]
    assert summary["objects"][0]["sha256"] == "aa"


def test_build_reconstruction_on_a_non_dict_is_empty():
    summary = build_reconstruction("not a dict")
    assert summary["objects"] == []
    assert summary["skipped_flows"] == 0
    assert all(v == 0 for v in summary["counts"].values())


def test_build_reconstruction_on_an_empty_dict_is_empty():
    summary = build_reconstruction({})
    assert summary["objects"] == []
    assert summary["counts"]["COMPLETE"] == 0


# ── CLI panel ────────────────────────────────────────────────────────────────
class _Result:
    def __init__(self, reconstruction=None):
        self.reconstruction = reconstruction or {}


def _panel(result) -> str:
    from packetiq.cli import _print_reconstruction, ui
    with ui.console.capture() as cap:        # capture at the Console (capsys is order-dependent here)
        _print_reconstruction(result)
    return cap.get()


def test_cli_panel_is_silent_when_nothing_was_reconstructed():
    assert _panel(_Result()).strip() == ""


def test_cli_panel_summarises_complete_partial_unsupported_and_skipped():
    recon = build_reconstruction({
        "files": [{"declared_length": 10, "size": 4, "name": "a", "sha256": "a"},
                  {"size": 9, "sha256": "b"}],
        "unidentified": 1,
        "skipped_flows": 2,
    })
    out = _panel(_Result(recon))
    assert "RECONSTRUCTION" in out
    assert "1 complete, 1 partial" in out
    assert "unsupported" in out
    assert "skipped at the reassembly cap" in out
