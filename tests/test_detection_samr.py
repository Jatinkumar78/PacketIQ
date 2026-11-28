"""Tests for SAMR user full-name extraction (`packetiq.detection.samr`): the display
name ("Gabriel McDowell") behind a SAM account ("gmcdowell"), read from the SAMR
`QueryUserInfo` response inside an SMB2 Read/IOCTL response.

scapy decodes the frame only as far as SMB2, so the detector hand-reads the two
adjacent UTF-16LE strings (account then full name) from the response bytes; these
build a minimal SMB2 response carrying that pair.
"""

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from packetiq.detection import samr

SMB2_IOCTL = 0x0B
SMB2_READ = 0x08
SMB2_QUERY_DIRECTORY = 0x0E


def _smb2(body: bytes, *, command=SMB2_IOCTL, flags=0x01) -> bytes:
    """A 4-byte NBT prefix + a 64-byte SMB2 header (command and flags set) + body,
    so `\xfeSMB` sits at a non-zero offset as it does on the wire."""
    hdr = bytearray(64)
    hdr[0:4] = b"\xfeSMB"
    hdr[4:6] = (64).to_bytes(2, "little")
    hdr[12:14] = command.to_bytes(2, "little")
    hdr[16:20] = flags.to_bytes(4, "little")
    return b"\x00\x00\x00\x00" + bytes(hdr) + body


def _user_info(account: str, full: str) -> bytes:
    """The two adjacent UTF-16LE strings a SAMPR_USER_ALL_INFORMATION packs, each
    separated from the surrounding NDR bytes by NULs (which break the UTF-16 run)."""
    pad = b"\x00" * 8
    return pad + account.encode("utf-16-le") + pad + full.encode("utf-16-le") + b"\x00\x00"


def _pkt(payload: bytes, *, sport=445, dport=50000):
    return Ether() / IP(src="10.9.11.2", dst="10.9.11.135") / TCP(sport=sport, dport=dport) / Raw(load=payload)


def _run(packets):
    acc = samr.SamrAccumulator()
    for p in packets:
        acc.feed(p)
    return acc


# ── extraction ────────────────────────────────────────────────────────────────

def test_full_name_is_read_from_an_ioctl_response():
    acc = _run([_pkt(_smb2(_user_info("gmcdowell", "Gabriel McDowell")))])
    assert acc.summary() == {"full_names": {"gmcdowell": "Gabriel McDowell"}}


def test_a_read_response_is_also_scanned():
    acc = _run([_pkt(_smb2(_user_info("jdoe", "Jane Doe"), command=SMB2_READ))])
    assert acc.summary()["full_names"] == {"jdoe": "Jane Doe"}


def test_the_account_key_is_lower_cased():
    acc = _run([_pkt(_smb2(_user_info("GMcDowell", "Gabriel McDowell")))])
    assert acc.summary()["full_names"] == {"gmcdowell": "Gabriel McDowell"}


# ── the response / command gate ───────────────────────────────────────────────

def test_a_request_not_a_response_is_ignored():
    acc = _run([_pkt(_smb2(_user_info("gmcdowell", "Gabriel McDowell"), flags=0x00))])
    assert acc.summary() == {}


def test_a_non_rpc_command_is_ignored():
    # A directory-listing response is not RPC output, so it is not scanned.
    acc = _run([_pkt(_smb2(_user_info("gmcdowell", "Gabriel McDowell"), command=SMB2_QUERY_DIRECTORY))])
    assert acc.summary() == {}


def test_non_smb2_non_tcp_and_truncated_frames_are_ignored():
    acc = _run([
        _pkt(b"\x00\x00\x00\x00no smb2 marker here, just bytes " + b"\x00" * 40),  # no \xfeSMB
        Ether() / ARP(),                                                           # no TCP
        _pkt(b"xxxx\xfeSMB\x40\x00"),                                              # SMB2 too short for the header
    ])
    assert acc.summary() == {}


# ── name-shape precision ──────────────────────────────────────────────────────

def test_a_group_name_with_a_digit_is_rejected():
    # "Domain Computers1" — the trailing count digit keeps a group out.
    acc = _run([_pkt(_smb2(_user_info("bb", "Domain Computers1")))])
    assert acc.summary() == {}


def test_a_single_word_display_name_is_not_taken():
    acc = _run([_pkt(_smb2(_user_info("svc", "Service")))])
    assert acc.summary() == {}


def test_summary_is_empty_when_nothing_was_seen():
    assert samr.SamrAccumulator().summary() == {}


# ── helpers ───────────────────────────────────────────────────────────────────

def test_is_account_shape():
    assert samr._is_account("gmcdowell")
    assert samr._is_account("svc_sql$")
    assert not samr._is_account("123")            # no letter
    assert not samr._is_account("has space")      # space
    assert not samr._is_account("")               # empty


def test_is_full_name_shape():
    assert samr._is_full_name("Gabriel McDowell")
    assert samr._is_full_name("John Q. Public")
    assert samr._is_full_name("O'Brien Smith")
    assert not samr._is_full_name("Service")              # one word
    assert not samr._is_full_name("Domain Computers1")    # a digit
    assert not samr._is_full_name("A")                    # too short / one word
    assert not samr._is_full_name("x" * 300 + " y")       # over the length cap
