"""Reconstruction classification (PacketIQ 3.0, PRE v1).

Pure functions that turn the signals PacketIQ already extracts — the file carver's
inventory and the Follow-Stream reassembly — into a :class:`ReconstructionStatus`.
No network, no clock, no new pass over the capture: everything here is derived from
data another component produced, so the status is reproducible and never fabricated.

Scope of this first slice:
* carved files are classified COMPLETE vs PARTIAL from exact completeness signals;
* reassembled streams the carver could not identify are counted as UNSUPPORTED;
* a followed stream is classified COMPLETE / PARTIAL / ENCRYPTED / FAILED on demand.
ENCRYPTED and FAILED are produced by the stream classifier (there is no key escrow
and no cleartext to carve), so a whole-capture file summary will show them as zero.
"""

from __future__ import annotations

import base64

from packetiq.reconstruction.status import ReconstructionStatus

# TLS/SSL record content types: ChangeCipherSpec, Alert, Handshake, ApplicationData.
# A conversation whose first bytes are one of these followed by a 0x03 0x0n version
# is TLS, and its payload cannot be reconstructed from the capture without keys.
_TLS_CONTENT_TYPES = frozenset({0x14, 0x15, 0x16, 0x17})


def classify_file(record: dict) -> ReconstructionStatus:
    """Completeness of one carved file, from the carver's own signals.

    Exact when the HTTP response declared a ``Content-Length`` (``declared_length``):
    fewer carved bytes than declared means a truncated download. With no declared
    length, falls back to whether the per-flow reassembly cap was reached (``capped``).
    Positive evidence of truncation always wins over a hopeful "complete".
    """
    declared = record.get("declared_length")
    size = int(record.get("size", 0) or 0)
    if declared is not None:
        return (ReconstructionStatus.PARTIAL if size < int(declared)
                else ReconstructionStatus.COMPLETE)
    if record.get("capped"):
        return ReconstructionStatus.PARTIAL
    return ReconstructionStatus.COMPLETE


def _looks_encrypted(view: dict) -> bool:
    """True when the stream's first bytes are a TLS record. Reads the first chunk's
    exact bytes (its base64), never the lossy printable text, so a binary payload is
    judged on what was really on the wire."""
    chunks = view.get("chunks") or []
    if not chunks:
        return False
    try:
        head = base64.b64decode(chunks[0].get("b64") or "")
    except ValueError:  # malformed base64 — not something we can call encrypted
        return False
    return (len(head) >= 3 and head[0] in _TLS_CONTENT_TYPES
            and head[1] == 0x03 and head[2] <= 0x04)


def classify_stream(view: dict) -> ReconstructionStatus:
    """Status for a Follow-Stream reconstruction — the view returned by
    ``inspect.follow_stream``. Encryption is reported ahead of truncation: a TLS
    conversation's content is out of reach whether or not the capture was complete."""
    if not view or not view.get("chunks"):
        return ReconstructionStatus.FAILED
    if _looks_encrypted(view):
        return ReconstructionStatus.ENCRYPTED
    if view.get("truncated"):
        return ReconstructionStatus.PARTIAL
    return ReconstructionStatus.COMPLETE


def build_reconstruction(file_transfers: dict) -> dict:
    """Per-analysis reconstruction summary, derived purely from the carver's
    inventory (``result.file_transfers``) — no extra pass over the capture.

    Returns the classified objects, a count per status, and the two aggregate
    figures the carver already tracks: reassembled-but-unidentified streams
    (UNSUPPORTED) and flows skipped once the flow cap was reached.
    """
    ft = file_transfers if isinstance(file_transfers, dict) else {}
    files = ft.get("files") or []
    counts = {status.value: 0 for status in ReconstructionStatus}
    objects: list[dict] = []
    for f in files:
        status = classify_file(f)
        counts[status.value] += 1
        objects.append({
            "name": f.get("name", ""),
            "sha256": f.get("sha256", ""),
            "file_type": f.get("file_type", ""),
            "size": int(f.get("size", 0) or 0),
            "server": f.get("server", ""),
            "client": f.get("client", ""),
            "status": status.value,
        })
    unsupported = int(ft.get("unidentified", 0) or 0)
    counts[ReconstructionStatus.UNSUPPORTED.value] += unsupported
    return {
        "objects": objects,
        "counts": counts,
        "unsupported_streams": unsupported,
        "skipped_flows": int(ft.get("skipped_flows", 0) or 0),
    }
