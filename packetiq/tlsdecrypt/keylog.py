"""Parsing and validation of an SSLKEYLOGFILE (NSS Key Log Format).

PacketIQ never derives keys itself — a keylog is written by the TLS *client* (a
browser or any app honouring ``SSLKEYLOGFILE``) and supplied by the user. This
module only reads it to report, honestly, how many usable secrets it holds and of
which kind, and to refuse a file that is empty or malformed before tshark is run.

Reference: draft-ietf-tls-keylogfile (the de-facto NSS format Wireshark reads).
"""

from __future__ import annotations

from dataclasses import dataclass, field

# The secret labels Wireshark understands, covering TLS 1.2 (CLIENT_RANDOM) and
# the TLS 1.3 handshake/traffic/exporter secrets.
_LABELS = frozenset({
    "CLIENT_RANDOM",
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
    "EARLY_EXPORTER_SECRET",
})

_HEX = frozenset("0123456789abcdefABCDEF")


@dataclass
class KeylogInfo:
    """A summary of a keylog's contents — counts only, never the secrets."""

    labels: dict[str, int] = field(default_factory=dict)
    secrets: int = 0
    client_randoms: int = 0


def _is_hex(value: str) -> bool:
    return bool(value) and all(ch in _HEX for ch in value)


def parse_keylog(text: str) -> KeylogInfo:
    """Count the valid secret lines in a keylog, grouped by label. Blank lines,
    comments (``#``) and malformed lines are ignored, so a stray line never makes
    an otherwise-good keylog look invalid."""
    labels: dict[str, int] = {}
    randoms: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 3:
            continue
        label, client_random, secret = parts
        if label not in _LABELS or not _is_hex(client_random) or not _is_hex(secret):
            continue
        labels[label] = labels.get(label, 0) + 1
        randoms.add(client_random.lower())
    return KeylogInfo(labels=labels, secrets=sum(labels.values()),
                      client_randoms=len(randoms))
