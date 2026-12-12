"""Unit tests for Follow Stream (Wireshark-style conversation reassembly)."""

import base64

from scapy.all import ICMP, IP, TCP, UDP, Raw

from packetiq.inspect import (
    _full_payload,
    _printable,
    _seq_of,
    _stream_key,
    build_stream,
    follow_stream,
    stream_endpoints,
)


def _pk(src, dst, sport, dport, load=b"", seq=0, proto="TCP"):
    l4 = TCP(sport=sport, dport=dport, seq=seq) if proto == "TCP" else UDP(sport=sport, dport=dport)
    p = IP(src=src, dst=dst) / l4
    return (p / Raw(load=load)) if load else p


# ── small helpers ─────────────────────────────────────────────────────────────
def test_stream_endpoints():
    assert stream_endpoints(_pk("1.1.1.1", "2.2.2.2", 1, 2)) == (
        "TCP", ("1.1.1.1", 1), ("2.2.2.2", 2))
    assert stream_endpoints(IP(src="1.1.1.1", dst="2.2.2.2") / ICMP()) is None  # not TCP/UDP
    assert stream_endpoints(TCP(sport=1, dport=2)) is None                      # no IP → no src


def test_stream_key_is_direction_independent():
    assert _stream_key(("a", 1), ("b", 2)) == _stream_key(("b", 2), ("a", 1))


def test_full_payload_and_seq():
    assert _full_payload(_pk("1.1.1.1", "2.2.2.2", 1, 2, load=b"hi"), "TCP") == b"hi"
    assert _full_payload(_pk("1.1.1.1", "2.2.2.2", 1, 2, load=b"yo", proto="UDP"), "UDP") == b"yo"
    assert _seq_of(_pk("1.1.1.1", "2.2.2.2", 1, 2, seq=42)) == 42

    class _Boom:
        def __getitem__(self, k):
            raise ValueError("no such layer")

    assert _full_payload(_Boom(), "TCP") == b""
    assert _full_payload(_Boom(), "UDP") == b""
    assert _seq_of(_Boom()) is None


def test_printable():
    assert _printable(b"AB\x00\t") == "AB.\t"


# ── build_stream (pure assembler) ──────────────────────────────────────────────
def test_build_stream_empty():
    assert build_stream([]) == {
        "chunks": [], "c2s_bytes": 0, "s2c_bytes": 0, "packets": 0, "truncated": False}


def test_build_stream_merge_and_switch():
    segs = [{"dir": "c2s", "seq": 1, "order": 0, "data": b"AB"},
            {"dir": "c2s", "seq": 3, "order": 1, "data": b"CD"},   # merges with the run above
            {"dir": "s2c", "seq": 1, "order": 2, "data": b"XY"},   # direction switch → new chunk
            {"dir": "c2s", "seq": 5, "order": 3, "data": b"EF"}]   # switch back → new chunk
    v = build_stream(segs)
    assert [c["dir"] for c in v["chunks"]] == ["c2s", "s2c", "c2s"]
    assert v["chunks"][0]["text"] == "ABCD"
    assert base64.b64decode(v["chunks"][0]["b64"]) == b"ABCD"
    assert v["c2s_bytes"] == 6 and v["s2c_bytes"] == 2
    assert v["packets"] == 4 and v["truncated"] is False


def test_build_stream_retransmission_and_empty():
    segs = [{"dir": "c2s", "seq": 1, "order": 0, "data": b""},    # empty → skipped
            {"dir": "c2s", "seq": 1, "order": 1, "data": b"AB"},
            {"dir": "c2s", "seq": 1, "order": 2, "data": b"AB"}]  # same (seq,len) → retransmission
    v = build_stream(segs)
    assert v["packets"] == 1
    assert v["chunks"][0]["text"] == "AB"


def test_build_stream_truncation():
    segs = [{"dir": "c2s", "seq": 1, "order": 0, "data": b"ABCD"},  # cut to "ABC"
            {"dir": "c2s", "seq": 5, "order": 1, "data": b"EF"}]    # no room left → dropped
    v = build_stream(segs, max_bytes=3)
    assert v["truncated"] is True
    assert v["c2s_bytes"] == 3
    assert v["chunks"][0]["text"] == "ABC"
    assert v["packets"] == 1


def test_build_stream_udp_has_no_seq_dedup():
    segs = [{"dir": "c2s", "seq": None, "order": 0, "data": b"hi"},
            {"dir": "c2s", "seq": None, "order": 1, "data": b"hi"}]  # kept — UDP has no seq
    v = build_stream(segs)
    assert v["packets"] == 2
    assert v["chunks"][0]["text"] == "hihi"


# ── follow_stream (collection + reassembly over scapy packets) ─────────────────
def test_follow_stream_tcp():
    pkts = [
        (0, _pk("1.1.1.1", "2.2.2.2", 1111, 80, b"GET /x HTTP/1.0\r\n\r\n", seq=1)),
        (1, _pk("2.2.2.2", "1.1.1.1", 80, 1111, b"HTTP/1.0 200 OK\r\n\r\nBODY", seq=1)),
        (2, _pk("9.9.9.9", "8.8.8.8", 53, 53, b"other", proto="UDP")),   # unrelated flow
        (3, IP(src="1.1.1.1", dst="2.2.2.2") / ICMP()),                  # not a stream → skipped
    ]
    v = follow_stream(iter(pkts), 0)
    assert v["proto"] == "TCP"
    assert v["client"] == "1.1.1.1:1111"
    assert v["server"] == "2.2.2.2:80"
    assert v["packets"] == 2
    assert v["chunks"][0]["dir"] == "c2s" and "GET /x" in v["chunks"][0]["text"]
    assert v["chunks"][1]["dir"] == "s2c" and "BODY" in v["chunks"][1]["text"]

    # an index that isn't a TCP/UDP packet (the ICMP) or isn't present → None
    assert follow_stream(iter(pkts), 3) is None
    assert follow_stream(iter(pkts), 999) is None


def test_follow_stream_udp():
    pkts = [(0, _pk("1.1.1.1", "2.2.2.2", 5000, 53, b"\x00\x01query", proto="UDP")),
            (1, _pk("2.2.2.2", "1.1.1.1", 53, 5000, b"\x00\x01answer", proto="UDP"))]
    v = follow_stream(iter(pkts), 1)
    assert v["proto"] == "UDP"
    assert v["packets"] == 2
    assert v["client"] == "1.1.1.1:5000"      # client = sender of the first segment
