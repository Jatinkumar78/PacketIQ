"""Authorised TLS decryption (3.0, Phase 6).

Opt-in, local, and honest: given a user-supplied SSLKEYLOGFILE, PacketIQ shells
out to tshark (GPLv2, subprocess-only) to decrypt the TLS in a capture and read
back the application-layer exchanges. PacketIQ derives no keys and makes no
network calls; the key material never leaves the host.
"""

from __future__ import annotations

from .decryptor import decrypt_capture
from .models import DecryptedFlow, HttpExchange, TlsDecryptionResult, to_payload

__all__ = [
    "decrypt_capture",
    "to_payload",
    "TlsDecryptionResult",
    "DecryptedFlow",
    "HttpExchange",
]
