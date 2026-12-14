"""The reconstruction-status taxonomy (PacketIQ 3.0, Protocol Reconstruction Engine).

How completely a transferred object or a conversation was rebuilt from the packets.
Every value is a statement about the evidence actually on the wire, never a guess:

* ``COMPLETE``    — fully reassembled and identified; every byte the sender declared
  (an HTTP ``Content-Length``) was present in the capture.
* ``PARTIAL``     — reassembled, but demonstrably short: fewer bytes than the declared
  length, or the per-flow reassembly cap was reached mid-transfer.
* ``ENCRYPTED``   — the conversation is TLS/SSL, so its content cannot be reconstructed
  from the capture without keys. Assigned to a followed stream, not to a carved file.
* ``UNSUPPORTED`` — bytes were reassembled but no parser recognised the content (an
  unknown file magic or an un-handled protocol).
* ``FAILED``      — a reassembly attempt yielded nothing usable.

The string values are stable and are what ``evidence_file.reconstruction_status`` stores,
so they must not be renamed without a migration.
"""

from __future__ import annotations

from enum import Enum


class ReconstructionStatus(str, Enum):
    """Completeness of a reconstructed object or stream. A ``str`` enum so a member
    compares equal to and serialises as its plain value (e.g. ``"COMPLETE"``)."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    ENCRYPTED = "ENCRYPTED"
    UNSUPPORTED = "UNSUPPORTED"
    FAILED = "FAILED"

    def __str__(self) -> str:  # so str(status) is the bare value, not "ReconstructionStatus.COMPLETE"
        return self.value
