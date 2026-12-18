"""File forensics (PacketIQ 3.0, Phase 3): entropy, MIME and PE structure.

The PE tests build a minimal-but-real PE32 so `pefile` genuinely parses it — the
import table, sections, timestamp and (absent) certificate table are all read back
from bytes we laid out, never asserted from a hand-waved stub. The trick is to put
the section at file offset == virtual address (0x200), so an RVA inside it maps to
the same file offset and the import directory needs no RVA arithmetic.
"""

from __future__ import annotations

import struct

from packetiq.forensics import analyze_bytes, mime_for, shannon_entropy
from packetiq.forensics.pe import analyze as pe_analyze

_BASE = 0x200
_HIGH = bytes(range(256)) * 4   # uniform bytes → entropy 8.0


def _pe(symbols=("VirtualAlloc", "ExitProcess"), sec_name=b".idata",
        sec_chars=0x40000040, sec_fill=b"", signed=False,
        timestamp=0x5F000000, characteristics=0x0102) -> bytes:
    """Build a minimal PE32. With ``symbols`` it carries a kernel32 import table in
    its one section; otherwise the section holds ``sec_fill``."""
    sec = bytearray()
    import_size = 0
    if symbols:
        n = len(symbols)
        ilt_off = _BASE + 40                       # after the two 20-byte descriptors
        names_off = ilt_off + (n + 1) * 4
        name_rvas, blob, cursor = [], bytearray(), names_off
        for sym in symbols:
            name_rvas.append(cursor)
            entry = struct.pack("<H", 0) + sym.encode() + b"\x00"
            blob += entry
            cursor += len(entry)
        dllname_off = cursor
        blob += b"kernel32.dll\x00"
        sec += struct.pack("<IIIII", ilt_off, 0, 0, dllname_off, ilt_off)
        sec += struct.pack("<IIIII", 0, 0, 0, 0, 0)           # null descriptor
        for rva in name_rvas:
            sec += struct.pack("<I", rva)
        sec += struct.pack("<I", 0)                           # ILT terminator
        sec += blob
        import_size = 40
    else:
        sec += sec_fill or (b"\x00" * 16)

    raw_size = (len(sec) + 0x1FF) & ~0x1FF
    sec += b"\x00" * (raw_size - len(sec))

    opt = bytearray()
    opt += struct.pack("<H", 0x10b)                           # PE32
    opt += bytes([9, 0])
    opt += struct.pack("<III", raw_size, 0, 0)
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<II", 0x1000, _BASE)
    opt += struct.pack("<I", 0x400000)
    opt += struct.pack("<II", 0x200, 0x200)
    opt += struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<I", _BASE + raw_size)
    opt += struct.pack("<I", 0x200)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<H", 2)
    opt += struct.pack("<H", 0)
    opt += struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<I", 16)                              # NumberOfRvaAndSizes
    dirs = [(0, 0)] * 16
    dirs[1] = (_BASE, import_size)                            # IMPORT
    dirs[4] = (0x1000, 8) if signed else (0, 0)              # SECURITY (cert table)
    for va, size in dirs:
        opt += struct.pack("<II", va, size)

    coff = struct.pack("<HHIIIHH", 0x14c, 1, timestamp, 0, 0, len(opt), characteristics)
    sechdr = struct.pack("<8sIIIIIIHHI", sec_name, len(sec), _BASE, raw_size,
                         _BASE, 0, 0, 0, 0, sec_chars)
    dos = bytearray(b"MZ" + b"\x00" * 62)
    struct.pack_into("<I", dos, 0x3C, 0x40)                   # e_lfanew → 0x40
    head = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sechdr
    head += b"\x00" * (_BASE - len(head))
    return head + bytes(sec)


# ── entropy ───────────────────────────────────────────────────────────────────
def test_entropy_is_zero_for_empty_and_max_for_uniform():
    assert shannon_entropy(b"") == 0.0
    assert round(shannon_entropy(_HIGH), 2) == 8.0
    assert shannon_entropy(b"AAAAAAAA") == 0.0           # one symbol → no entropy


# ── mime ────────────────────────────────────────────────────────────────────
def test_mime_maps_known_types_and_falls_back():
    assert mime_for("PDF") == "application/pdf"
    assert mime_for("PE/EXE (Windows)") == "application/vnd.microsoft.portable-executable"
    assert mime_for("something odd") == "application/octet-stream"
    assert mime_for("") == "application/octet-stream"


# ── analyze_bytes ───────────────────────────────────────────────────────────
def test_high_entropy_non_compressed_type_is_flagged():
    out = analyze_bytes(_HIGH, "")
    assert out["entropy"] == 8.0
    assert out["flags"] == ["high entropy — likely packed, encrypted or compressed"]


def test_high_entropy_compressed_type_is_not_flagged():
    assert analyze_bytes(_HIGH, "GZIP")["flags"] == []     # high entropy is expected here


def test_low_entropy_is_not_flagged():
    assert analyze_bytes(b"hello world " * 40, "")["flags"] == []


def test_analyze_bytes_runs_pe_analysis_for_a_pe():
    out = analyze_bytes(_pe(), "PE/EXE (Windows)")
    assert out["mime_type"] == "application/vnd.microsoft.portable-executable"
    assert out["pe"]["imports"][0]["dll"] == "kernel32.dll"


def test_analyze_bytes_omits_pe_when_not_parseable():
    out = analyze_bytes(b"MZ" + b"\x00" * 200, "PE/EXE (Windows)")
    assert "pe" not in out


def test_analyze_bytes_does_not_attempt_pe_for_other_types():
    assert "pe" not in analyze_bytes(b"%PDF-1.7\n", "PDF")


# ── pe.analyze ────────────────────────────────────────────────────────────────
def test_pe_analyze_reads_imports_sections_and_headers():
    info = pe_analyze(_pe())
    assert info["machine"] == "x86"
    assert info["is_dll"] is False
    assert info["signed"] is False
    assert info["compile_time_utc"].endswith("UTC")
    assert info["imports"] == [
        {"dll": "kernel32.dll", "symbols": ["VirtualAlloc", "ExitProcess"], "count": 2}]
    assert info["notable_imports"] == ["VirtualAlloc"]
    assert info["sections"][0]["name"] == ".idata"


def test_pe_analyze_flags_a_signed_packed_rwx_section():
    info = pe_analyze(_pe(symbols=(), sec_name=b".text", sec_chars=0xE0000020,
                            sec_fill=_HIGH, signed=True))
    assert info["signed"] is True
    assert info["imports"] == []
    section = info["sections"][0]
    assert "writable+executable" in section["flags"]
    assert "high-entropy" in section["flags"]
    assert any("writable and executable" in i for i in info["indicators"])
    assert any("high-entropy" in i for i in info["indicators"])


def test_pe_analyze_returns_none_for_malformed_and_non_pe():
    assert pe_analyze(b"MZ" + b"\x00" * 200) is None        # MZ but not a valid PE
    assert pe_analyze(b"not an executable at all") is None
