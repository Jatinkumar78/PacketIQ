"""Tests for the file-transfer synthesis (`packetiq.copilot.file_transfers`) and its
visible CLI panel — the inventory of files carved from the capture's reassembled streams,
each with its name, source, size and MD5/SHA-1/SHA-256, and the pre-computed answer line
for "the SHA-256 of the EXE sent from host:port".

The synthesiser is pure (the carver's summary dict in, text/JSON out), so these feed the
dict directly rather than building packets; the carver's own carving is covered by
`test_file_carving.py`.
"""

from packetiq.copilot import file_transfers as ft

SHA_EXE = "b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061"

FULL_EXE = {
    "name": "runner_ilove.exe",
    "url": "http://107.175.82.242:9000/wilow/runner_ilove.exe",
    "file_type": "PE/EXE (Windows)", "is_executable": True, "size": 1646592,
    "client": "10.10.1.128", "server": "107.175.82.242", "server_port": 9000,
    "content_type": "binary/octet-stream",
    "first_seen": 1.0, "first_seen_utc": "2026-10-01 19:30:36 UTC",
    "malicious": False, "malware_label": "", "malware_source": "",
    "md5": "cb50fe432a302b85845bc7ea98742c11",
    "sha1": "425efc5636affb32f4a72f73b5b80c26c54b15bc",
    "sha256": SHA_EXE,
}

# A benign download stripped to the fields the carver always fills: no request was
# matched, so no name/url/content-type/hashes beyond the one digest, and no port.
MINIMAL = {
    "name": "", "file_type": "GZIP", "is_executable": False, "size": 100,
    "client": "10.0.0.5", "server": "150.171.29.11",
    "first_seen": 0.0, "first_seen_utc": "", "malicious": False,
    "sha256": "d98979151396ea321e64898067cf9872a1ca6bc463e193dec30327a0f0d903a8",
}

MALICIOUS = {
    "name": "dropper.exe", "url": "http://evil.test/dropper.exe",
    "file_type": "PE/EXE (Windows)", "is_executable": True, "size": 4096,
    "client": "10.0.0.5", "server": "203.0.113.9", "server_port": 8080,
    "content_type": "application/octet-stream",
    "first_seen": 2.0, "first_seen_utc": "2026-10-01 20:00:00 UTC",
    "malicious": True, "malware_label": "Emotet", "malware_source": "MalwareBazaar",
    "strings": ["http://evil.test/c2"],
    "md5": "0" * 32, "sha1": "0" * 40, "sha256": "e" * 64,
}


def _summary(*files, skipped=0):
    return {"files": list(files), "skipped_flows": skipped}


# ── build_file_transfers ──────────────────────────────────────────────────────

def test_build_passes_through_files_with_a_hash():
    assert ft.build_file_transfers(_summary(FULL_EXE)) == [FULL_EXE]


def test_build_drops_entries_without_a_sha256_and_tolerates_none():
    assert ft.build_file_transfers({"files": [{"name": "x"}, "junk"]}) == []
    assert ft.build_file_transfers(None) == []
    assert ft.build_file_transfers({}) == []


# ── helpers ───────────────────────────────────────────────────────────────────

def test_endpoint_uses_port_when_present_and_omits_it_otherwise():
    assert ft._endpoint(FULL_EXE) == "107.175.82.242:9000"
    assert ft._endpoint(MINIMAL) == "150.171.29.11"


def test_label_names_the_file_or_marks_it_unnamed():
    assert ft._label(FULL_EXE).startswith("runner_ilove.exe — PE/EXE (Windows), 1,646,592 bytes")
    assert ft._label(MINIMAL).startswith("(unnamed file) — GZIP, 100 bytes")


# ── file_transfers_section ────────────────────────────────────────────────────

def test_section_is_empty_when_nothing_was_carved():
    assert ft.file_transfers_section(None) == ""
    assert ft.file_transfers_section(_summary()) == ""


def test_section_states_the_exe_hash_and_both_answer_lines():
    out = ft.file_transfers_section(_summary(FULL_EXE))
    assert "=== FILE TRANSFERS" in out
    assert "runner_ilove.exe — PE/EXE (Windows), 1,646,592 bytes" in out
    assert "Downloaded by   : 10.10.1.128  from  107.175.82.242:9000" in out
    assert "Source URL      : http://107.175.82.242:9000/wilow/runner_ilove.exe" in out
    assert "Content-Type    : binary/octet-stream" in out
    assert "First seen      : 2026-10-01 19:30:36 UTC" in out
    assert f"SHA-256         : {SHA_EXE}" in out
    assert "MD5             : cb50fe432a302b85845bc7ea98742c11" in out
    assert "SHA-1           : 425efc5636affb32f4a72f73b5b80c26c54b15bc" in out
    # The two phrasings the question uses, each resolved to the real digest.
    assert f"ANSWER — SHA-256 of the file sent from 107.175.82.242:9000: {SHA_EXE}" in out
    assert f"ANSWER — SHA-256 of the EXE sent from 107.175.82.242:9000: {SHA_EXE}" in out


def test_section_minimal_file_omits_absent_fields_and_has_no_exe_answer():
    out = ft.file_transfers_section(_summary(MINIMAL))
    assert "(unnamed file) — GZIP, 100 bytes" in out
    assert "Downloaded by   : 10.0.0.5  from  150.171.29.11" in out
    # The labelled detail lines are absent (substrings like "MD5" still appear in
    # the section's own header prose, so match the field label with its colon).
    for label in ("Source URL      :", "Content-Type    :", "First seen      :",
                  "MD5             :", "SHA-1           :"):
        assert label not in out
    # Non-executable: only the generic answer line, never the EXE one.
    assert "ANSWER — SHA-256 of the file sent from 150.171.29.11:" in out
    assert "ANSWER — SHA-256 of the EXE" not in out


def test_section_flags_a_known_malicious_file_with_its_verdict_and_strings():
    out = ft.file_transfers_section(_summary(MALICIOUS))
    assert "VERDICT         : KNOWN-MALICIOUS — Emotet (MalwareBazaar)" in out
    assert "embedded string : http://evil.test/c2" in out


def test_section_malicious_without_a_feed_source_omits_the_parenthetical():
    nosrc = {**MALICIOUS, "malware_source": "", "strings": []}
    out = ft.file_transfers_section(_summary(nosrc))
    assert "VERDICT         : KNOWN-MALICIOUS — Emotet" in out
    assert "Emotet (" not in out


# ── file_transfers_payload ────────────────────────────────────────────────────

def test_payload_is_empty_when_nothing_was_carved():
    assert ft.file_transfers_payload(None) == {}
    assert ft.file_transfers_payload(_summary()) == {}


def test_payload_carries_the_files_and_the_skipped_count():
    pay = ft.file_transfers_payload(_summary(FULL_EXE, MALICIOUS, skipped=3))
    assert [f["sha256"] for f in pay["files"]] == [SHA_EXE, "e" * 64]
    assert pay["skipped_flows"] == 3


# ── CLI panel ─────────────────────────────────────────────────────────────────

class _Result:
    def __init__(self, file_transfers=None):
        self.file_transfers = file_transfers or {}


def _panel_output(result) -> str:
    from packetiq.cli import _print_file_transfers, ui
    with ui.console.capture() as cap:
        _print_file_transfers(result)
    return cap.get()


def test_cli_panel_silent_when_no_file_was_carved():
    assert _panel_output(_Result()).strip() == ""


def test_cli_panel_shows_the_exe_name_endpoint_and_full_sha256():
    out = _panel_output(_Result(_summary(FULL_EXE)))
    assert "FILE TRANSFERS" in out
    assert "runner_ilove.exe" in out
    assert "[EXE]" in out
    # The 64-char digest stays one intact token at the fixed 80-column test width.
    assert SHA_EXE in out
    assert "107.175.82.242:9000" in out


def test_cli_panel_marks_a_malicious_file_and_its_verdict():
    out = _panel_output(_Result(_summary(MALICIOUS)))
    assert "[MALICIOUS]" in out
    assert "Emotet" in out and "MalwareBazaar" in out


def test_cli_panel_labels_a_plain_file_by_its_type():
    out = _panel_output(_Result(_summary(MINIMAL)))
    assert "[GZIP]" in out
    assert MINIMAL["sha256"] in out


# ── file forensics (3.0 Phase 3) ──────────────────────────────────────────────

FORENSIC_EXE = {
    **FULL_EXE,
    "forensics": {
        "entropy": 7.9,
        "mime_type": "application/vnd.microsoft.portable-executable",
        "flags": ["high entropy — likely packed, encrypted or compressed"],
        "pe": {
            "machine": "x86", "is_dll": False,
            "compile_time_utc": "2020-07-04 04:05:20 UTC", "signed": False,
            "sections": [{"name": ".text", "virtual_size": 100, "raw_size": 512,
                          "entropy": 7.8, "flags": ["high-entropy"]}],
            "imports": [{"dll": "kernel32.dll", "symbols": ["VirtualAlloc"], "count": 1}],
            "notable_imports": ["VirtualAlloc"],
            "indicators": ["section .text is high-entropy (7.8) — likely packed"],
        },
    },
}

MINIMAL_FORENSICS = {
    **MINIMAL,
    "forensics": {"entropy": 3.1, "mime_type": "application/gzip", "flags": []},
}


def test_forensic_lines_empty_without_forensics():
    assert ft.forensic_lines(FULL_EXE) == []


def test_forensic_lines_cover_entropy_mime_and_pe():
    lines = ft.forensic_lines(FORENSIC_EXE)
    assert lines[0].startswith("Entropy 7.9/8.0 — high entropy")
    assert any(line.startswith("MIME ") for line in lines)
    assert any("PE x86" in line and "signed=no" in line for line in lines)
    assert any("notable APIs imported: VirtualAlloc" in line for line in lines)
    assert any(line.startswith("PE indicator:") for line in lines)


def test_forensic_lines_minimal_is_just_entropy_and_mime():
    lines = ft.forensic_lines(MINIMAL_FORENSICS)
    assert lines == ["Entropy 3.1/8.0", "MIME application/gzip"]


def test_section_carries_the_forensics():
    out = ft.file_transfers_section(_summary(FORENSIC_EXE))
    assert "Entropy 7.9/8.0" in out
    assert "PE x86" in out


def test_cli_panel_shows_forensics():
    out = _panel_output(_Result(_summary(FORENSIC_EXE)))
    assert "Entropy 7.9/8.0" in out
    assert "notable APIs imported: VirtualAlloc" in out
