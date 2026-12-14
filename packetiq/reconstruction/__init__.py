"""Protocol Reconstruction Engine (PRE) — PacketIQ 3.0.

A thin, pure layer over the components that already reassemble bytes (the file
carver and Follow-Stream). It assigns each reconstructed object or conversation a
:class:`ReconstructionStatus` and rolls the carver inventory up into a per-analysis
summary. The status is persisted on ``evidence_file.reconstruction_status`` and is
surfaced in the live result, so a reader can tell a complete capture from a partial
or encrypted one without re-running anything.
"""

from __future__ import annotations

from packetiq.reconstruction.engine import (
    build_reconstruction,
    classify_file,
    classify_stream,
)
from packetiq.reconstruction.status import ReconstructionStatus

__all__ = [
    "ReconstructionStatus",
    "build_reconstruction",
    "classify_file",
    "classify_stream",
]
