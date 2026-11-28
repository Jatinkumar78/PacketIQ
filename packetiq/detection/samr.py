"""
SAMR user full-name extraction — the display name ("Gabriel McDowell") behind a
SAM account name ("gmcdowell").

A responder's incident report asks for the *full name* of the user on the infected
host, and in an Active Directory capture that answer lives in **SAMR** (the SAM
Remote protocol): a `SamrQueryInformationUser` response carries a
`SAMPR_USER_ALL_INFORMATION` structure whose fields include the account name and,
right after it, the user's full name.

Why this is hand-parsed
-----------------------
SAMR rides inside SMB2 named-pipe traffic (an IOCTL or Read response on tcp/445),
and scapy decodes the frame only as far as the SMB2 layer — the DCE/RPC stub and
its NDR-marshalled strings are left as opaque bytes. Rather than implement an NDR
parser, this reads the one fact it needs: in `SAMPR_USER_ALL_INFORMATION` the
string buffers are marshalled in field order, so the account name is immediately
followed by the full name, both UTF-16LE. It extracts that adjacent
(account, full-name) pair from the response bytes.

Precision
---------
The scan is confined to SMB2 Read/IOCTL *responses* (where RPC output lives, not
file listings), the first string must be SAM-account-shaped and the second a
two-word person's name with no digits (which keeps a group name like
"Domain Computers1" out). The map it produces is then joined to the Kerberos user
accounts in `copilot.host_identity`, so only a name belonging to a real user on
the host is ever surfaced — a stray pair for a non-user string never reaches an
answer. No event is emitted: a user's name is identity evidence, not an alert.
"""

from __future__ import annotations

import contextlib
import re

from scapy.layers.inet import TCP

_SMB2_MAGIC = b"\xfeSMB"
_SMB2_READ = 0x08
_SMB2_IOCTL = 0x0B
_FLAGS_RESPONSE = 0x01          # SMB2_FLAGS_SERVER_TO_REDIR

# A run of printable UTF-16LE characters (2..128), as the SAMR strings appear.
_U16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){2,128}")
# A SAM account name: letters/digits/._$- , at least one letter, no spaces.
_ACCOUNT = re.compile(r"^[A-Za-z0-9._$-]{1,64}$")
# One word of a person's name: starts with a letter, then letters or ' . - .
_NAME_PART = re.compile(r"^[A-Za-z][A-Za-z.'-]*$")


class SamrAccumulator:
    """Collects {SAM account -> full name} from SAMR responses over one PCAP pass.
    `feed(pkt)` filters internally, so it can share the engine's single raw-packet
    stream with the other packet-level detectors."""

    def __init__(self) -> None:
        self.full_names: dict[str, str] = {}   # samaccountname (lower) -> full name

    def feed(self, pkt) -> None:
        with contextlib.suppress(Exception):
            self._feed(pkt)

    def _feed(self, pkt) -> None:
        if not pkt.haslayer(TCP):
            return
        payload = bytes(pkt[TCP].payload)
        idx = payload.find(_SMB2_MAGIC)
        if idx < 0 or len(payload) < idx + 20:
            return
        # Only an SMB2 Read / IOCTL response carries named-pipe (RPC) output; this
        # confines the scan to where SAMR lives and skips file-listing responses.
        command = int.from_bytes(payload[idx + 12:idx + 14], "little")
        flags = int.from_bytes(payload[idx + 16:idx + 20], "little")
        if command not in (_SMB2_READ, _SMB2_IOCTL) or not (flags & _FLAGS_RESPONSE):
            return

        names = [m.group().decode("utf-16-le") for m in _U16_RUN.finditer(payload, idx)]
        # In SAMPR_USER_ALL_INFORMATION the account name is immediately followed by
        # the full name, so scan adjacent pairs for (account, display name).
        for account, name in zip(names, names[1:], strict=False):
            if _is_account(account) and _is_full_name(name):
                self.full_names.setdefault(account.lower(), name.strip())

    def summary(self) -> dict:
        return {"full_names": dict(sorted(self.full_names.items()))} if self.full_names else {}


def _is_account(value: str) -> bool:
    return bool(_ACCOUNT.match(value)) and any(c.isalpha() for c in value)


def _is_full_name(value: str) -> bool:
    """A person's display name: two or more name-shaped words, no digits. Requiring
    two words and rejecting digits keeps a group name ("Domain Computers1") and NDR
    count artifacts out while accepting "Gabriel McDowell", "John Q. Public",
    "O'Brien" forms."""
    value = value.strip()
    parts = value.split()
    return 2 <= len(value) <= 256 and len(parts) >= 2 and all(_NAME_PART.match(p) for p in parts)
