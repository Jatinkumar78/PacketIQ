"""File forensics (PacketIQ 3.0, Phase 3).

A pure layer over the bytes the file carver reassembled: Shannon entropy, a MIME
type, and PE structure (sections, imports, signing-table presence) via `pefile`.
It adds no new pass over the capture — the carver calls it inline with the body it
already has — and makes no claim beyond what the bytes and headers actually show.
"""

from __future__ import annotations

from packetiq.forensics.engine import analyze_bytes
from packetiq.forensics.entropy import shannon_entropy
from packetiq.forensics.mime import mime_for

__all__ = ["analyze_bytes", "mime_for", "shannon_entropy"]
