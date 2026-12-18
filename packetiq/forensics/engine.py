"""File-forensics orchestration (PacketIQ 3.0, Phase 3).

Given the bytes the file carver already reassembled, produce a forensic summary:
Shannon entropy, a MIME type, honest flags, and — for a parseable PE — its
structure. Pure and defensive: it never raises for valid ``bytes`` input, so the
carver can call it inline without risking the file inventory.
"""

from __future__ import annotations

from packetiq.forensics.entropy import shannon_entropy
from packetiq.forensics.mime import mime_for
from packetiq.forensics.pe import analyze as analyze_pe

_PE_TYPE = "PE/EXE (Windows)"

# Whole-file entropy at or above this is "notable" — but only for a type whose
# content is not already compressed/encrypted (where high entropy is expected).
_HIGH_FILE_ENTROPY = 7.2
_COMPRESSED_TYPES = frozenset({
    "GZIP", "ZIP/Office/JAR", "RAR archive", "JPEG image", "PNG image",
    "MS Office (OLE)", "PDF",
})


def analyze_bytes(body: bytes, file_type: str) -> dict:
    """Forensic summary of a carved file body.

    ``file_type`` is the carver's magic identification; it decides the MIME type,
    whether a high entropy reading is worth flagging, and whether PE analysis runs.
    """
    entropy = round(shannon_entropy(body), 2)
    out: dict = {"entropy": entropy, "mime_type": mime_for(file_type), "flags": []}
    if entropy >= _HIGH_FILE_ENTROPY and file_type not in _COMPRESSED_TYPES:
        out["flags"].append("high entropy — likely packed, encrypted or compressed")
    if file_type == _PE_TYPE:
        pe_info = analyze_pe(body)
        if pe_info is not None:
            out["pe"] = pe_info
    return out
