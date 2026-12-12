"""Passive TCP/IP stack fingerprinting from the SYN.

The option *layout* is what separates the TTL-64 stacks from one another, so the
parser must record it faithfully and the fingerprinter must narrow conservatively:
the Linux kernel stack cannot be told from Android, so both are kept, and a TTL a
SYN layout does not cover is never sharpened. Every rule here is grounded in the
real captures under datasets/real and documented p0f signatures — nothing guessed.
"""

from packetiq.detection import fingerprint as fp
from packetiq.extractor.data_extractor import ExtractionResult
from packetiq.parser.pcap_parser import PCAPParser

_decode = PCAPParser._decode_tcp_options


# ── Parser: the SYN option layout ─────────────────────────────────────────── #

def test_option_layout_is_recorded_in_wire_order_with_mss_and_wscale_values():
    # A full Linux-style SYN: MSS and WScale keep their value, the rest by presence.
    opts = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (7, 0)), ("NOP", None), ("WScale", 8)]
    assert _decode(opts) == "M1460,S,T,N,W8"


def test_every_option_kind_maps_to_its_own_token():
    opts = [("MSS", 1460), ("SAckOK", b""), ("SAck", (1, 2)), ("Timestamp", (7, 0)),
            ("NOP", None), ("WScale", 8), ("EOL", None),
            ("Experimental", 5),   # unknown option → first three letters
            "BareString",          # a non-tuple option object
            ("", None)]            # empty name → the "?" fallback
    assert _decode(opts) == "M1460,S,K,T,N,W8,E,Exp,Bar,?"


def test_mss_and_wscale_without_a_value_degrade_to_the_bare_letter():
    assert _decode([("MSS", None), ("WScale", None)]) == "M,W"


def test_no_options_is_none():
    assert _decode(None) is None
    assert _decode([]) is None


# ── Fingerprint helpers ───────────────────────────────────────────────────── #

def test_layout_drops_values_and_keeps_order():
    assert fp._layout("M1460,S,T,N,W0") == "M,S,T,N,W"
    assert fp._layout(None) == ""


def test_mss_is_read_from_the_option_string():
    assert fp._mss_of("M1460,S,T,N,W0") == 1460
    assert fp._mss_of("S,T,N,W0") is None      # no MSS present
    assert fp._mss_of(None) is None


def test_linux_layout_narrows_the_ttl64_family_but_keeps_android():
    # A Linux/Android SYN (datasets/real/pcaps/donbot.pcap, host 147.32.96.45).
    assert fp._refine("Linux / Android / macOS", 64, "M,S,T,N,W") == "Linux / Android"


def test_apple_layout_narrows_to_macos_ios():
    assert fp._refine("Linux / Android / macOS", 64, "M,N,W,N,N,T,S,E,E") == "macOS / iOS"


def test_refine_never_overrides_a_non_ttl64_verdict_or_an_unknown_layout():
    # Windows is decided by TTL 128; its layout must not be re-interpreted.
    assert fp._refine("Windows", 128, "M,N,N,S") == "Windows"
    # An unrecognised layout under TTL 64 stays coarse rather than guessing.
    assert fp._refine("Linux / Android / macOS", 64, "M,N,N,S") == "Linux / Android / macOS"
    # No SYN options at all → nothing to narrow with.
    assert fp._refine("Linux / Android / macOS", 64, "") == "Linux / Android / macOS"


# ── End to end over a crafted ExtractionResult ────────────────────────────── #

def test_detect_builds_the_signature_and_refined_guess_from_the_syn():
    res = ExtractionResult()
    res.src_ip_ttl = {"10.0.0.5": 56, "10.0.0.6": 120, "10.0.0.7": 64}
    res.src_syn_sig = {
        "10.0.0.5": {"window": 5840, "opts": "M1460,S,T,N,W0"},   # Linux SYN
        "10.0.0.6": {"window": 64240, "opts": "M1460,N,N,S"},     # Windows SYN
        # 10.0.0.7 has a TTL but never sent a SYN — no signature to add.
    }
    prints = {p.src_ip: p for p in fp.detect(res)}

    linux = prints["10.0.0.5"]
    assert linux.os_guess == "Linux / Android"
    assert linux.tcp_window == 5840
    assert linux.mss == 1460
    assert linux.tcp_signature == "64:5840:M1460,S,T,N,W0"

    win = prints["10.0.0.6"]
    assert win.os_guess == "Windows"
    assert win.tcp_signature == "128:64240:M1460,N,N,S"

    # A host with no SYN carries no stack signature at all.
    assert prints["10.0.0.7"].tcp_signature is None
    assert prints["10.0.0.7"].tcp_window is None
