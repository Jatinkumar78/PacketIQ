"""Tests for the domain-resolution (passive-DNS) feature: which domain each external
IP is, from DNS A/AAAA answers, TLS SNI and HTTP Host — the answer to "the domain
from <C2 IP>".

Covers the whole chain: the parser helpers (`dns_a_answers`, `tls_client_hello_sni`),
the parser capturing answers/SNI, the extractor's resolution map, and the
`copilot.resolutions` synthesis + its CLI panel.
"""

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, wrpcap
from scapy.packet import Raw

from packetiq.copilot import resolutions as res
from packetiq.extractor.data_extractor import DataExtractor
from packetiq.parser.pcap_parser import PCAPParser
from packetiq.utils.helpers import dns_a_answers, tls_client_hello_sni


def _client_hello(host: bytes) -> bytes:
    """A minimal but well-formed TLS ClientHello carrying `host` as the SNI."""
    ext_data = (len(host) + 3).to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host
    sni_ext = b"\x00\x00" + len(ext_data).to_bytes(2, "big") + ext_data
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00"            # ver + random + sid_len
            + b"\x00\x02\x00\x2f" + b"\x01\x00"             # cipher suites + compression
            + len(sni_ext).to_bytes(2, "big") + sni_ext)    # extensions
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


# ── helpers: dns_a_answers ──────────────────────────────────────────────────────

def _dns_reply(qname, answers):
    rrs = [DNSRR(rrname=name, type=typ, rdata=data) for name, typ, data in answers]
    pkt = (Ether() / IP() / UDP(sport=53, dport=40000) /
           DNS(qr=1, qd=DNSQR(qname=qname), ancount=len(rrs), an=rrs))
    return Ether(bytes(pkt))[DNS]


def test_dns_a_answers_returns_name_ip_pairs_for_a_and_aaaa():
    dns = _dns_reply("whitepepper.su", [("whitepepper.su", "A", "153.92.1.49")])
    assert dns_a_answers(dns) == [("whitepepper.su", "153.92.1.49")]


def test_dns_a_answers_keeps_aaaa_and_skips_other_record_types():
    dns = _dns_reply("x.test", [
        ("x.test", "CNAME", "real.test"),      # not an address record — skipped
        ("real.test", "AAAA", "2606:4700::1"),
    ])
    assert dns_a_answers(dns) == [("real.test", "2606:4700::1")]


def test_dns_a_answers_empty_when_no_answers():
    pkt = Ether() / IP() / UDP(dport=53) / DNS(qd=DNSQR(qname="q.test"))
    assert dns_a_answers(Ether(bytes(pkt))[DNS]) == []


# ── helpers: tls_client_hello_sni ───────────────────────────────────────────────

def test_tls_sni_extracted_from_a_client_hello():
    assert tls_client_hello_sni(_client_hello(b"whitepepper.su")) == "whitepepper.su"


def test_tls_sni_empty_for_non_client_hello_and_malformed():
    assert tls_client_hello_sni(b"GET / HTTP/1.1\r\n") == ""        # not TLS
    assert tls_client_hello_sni(b"\x16\x03\x01\x00\x05\x01\x00") == ""  # too short / truncated


def test_tls_sni_empty_when_client_hello_has_only_other_extensions():
    # A ClientHello whose only extension is not server_name (0x0017 len 0) — the
    # parser must walk past it and still return "".
    dummy = b"\x00\x17\x00\x00"
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
            + len(dummy).to_bytes(2, "big") + dummy)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    ch = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    assert tls_client_hello_sni(ch) == ""


def test_tls_sni_empty_when_truncated_before_the_extensions_length():
    # Ends right after the compression methods — no extensions-length field.
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    ch = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    assert tls_client_hello_sni(ch) == ""


# ── parser + extractor: the resolution map ──────────────────────────────────────

def test_parser_and_extractor_build_the_resolution_map(tmp_path):
    pkts = [
        # DNS A answer: domain → IP
        Ether() / IP(src="8.8.8.8", dst="10.0.0.5") / UDP(sport=53, dport=40000) /
        DNS(qr=1, qd=DNSQR(qname="whitepepper.su"),
            an=DNSRR(rrname="whitepepper.su", type="A", rdata="153.92.1.49")),
        # TLS SNI → destination IP
        Ether() / IP(src="10.0.0.5", dst="45.33.32.156") / TCP(sport=50000, dport=443) /
        Raw(load=_client_hello(b"sni.example")),
        # HTTP Host → destination IP
        Ether() / IP(src="10.0.0.5", dst="23.1.2.3") / TCP(sport=50001, dport=80) /
        Raw(load=b"GET / HTTP/1.1\r\nHost: host.example\r\n\r\n"),
    ]
    for i, p in enumerate(pkts):
        p.time = 1700000000.0 + i
    path = tmp_path / "res.pcap"
    wrpcap(str(path), pkts)

    ex = DataExtractor()
    for rec in PCAPParser(str(path)).stream():
        ex.feed(rec)
    r = ex.finalize()

    assert r.dns_resolutions.get("153.92.1.49") == ["whitepepper.su"]
    assert r.dns_resolutions.get("45.33.32.156") == ["sni.example"]
    assert r.dns_resolutions.get("23.1.2.3") == ["host.example"]


def test_add_resolution_filters_non_domains_and_normalises():
    ex = DataExtractor()
    ex._add_resolution("1.2.3.4", "Example.COM")          # lower-cased
    ex._add_resolution("1.2.3.4", "host.example:443")      # port stripped
    ex._add_resolution("", "orphan.test")                  # no IP — dropped
    ex._add_resolution("5.6.7.8", "")                      # no name — dropped
    ex._add_resolution("5.6.7.8", "9.9.9.9")               # IP literal, not a domain — dropped
    ex._add_resolution("5.6.7.8", "nodot")                 # no dot — dropped
    assert ex._resolutions["1.2.3.4"] == {"example.com", "host.example"}
    assert "5.6.7.8" not in ex._resolutions


# ── synthesiser ─────────────────────────────────────────────────────────────────

MAP = {
    "153.92.1.49": ["whitepepper.su"],          # high-abuse TLD
    "80.97.160.24": ["holiday-forever.cc"],     # high-abuse TLD
    "142.250.1.1": ["www.google.com"],          # benign
    "10.0.0.5": ["internal.local"],             # internal — never external
    "8.8.8.8": ["dns.google"],                  # benign external
}


def test_is_external_and_suspicious_helpers():
    assert res._is_external("153.92.1.49")
    assert not res._is_external("10.0.0.5")       # private
    assert not res._is_external("127.0.0.1")      # loopback
    assert not res._is_external("not-an-ip")
    assert res._suspicious_domain("whitepepper.su")
    assert not res._suspicious_domain("www.google.com")
    assert not res._suspicious_domain("nodot")
    assert res._ip_sort_key("1.2.3.4")[0] == 0
    assert res._ip_sort_key("bad")[0] == 1


def test_build_marks_suspicious_and_flagged_and_skips_internal():
    recs = res.build_resolutions(MAP, flagged_ips={"8.8.8.8"})
    ips = {r["ip"]: r for r in recs}
    assert "10.0.0.5" not in ips                   # internal excluded
    assert ips["153.92.1.49"]["notable"]           # high-abuse TLD
    assert ips["8.8.8.8"]["notable"]               # flagged by a detector
    assert not ips["142.250.1.1"]["notable"]       # benign
    # notable sort first
    assert recs[0]["notable"] and not recs[-1]["notable"]


def test_section_pre_computes_the_answer_line_and_counts_the_benign():
    out = res.resolutions_section(MAP, flagged_ips={"153.92.1.49"})
    assert "ANSWER — domain for 153.92.1.49: whitepepper.su" in out
    assert "ANSWER — domain for 80.97.160.24: holiday-forever.cc" in out
    assert "other external IPs resolved to common CDN" in out


def test_section_and_payload_empty_when_nothing_resolves():
    assert res.resolutions_section(None) == ""
    assert res.resolutions_section({"10.0.0.5": ["internal.local"]}) == ""   # only internal
    assert res.resolutions_payload(None) == {}


def test_payload_carries_every_external_resolution():
    pay = res.resolutions_payload(MAP)
    ips = {r["ip"] for r in pay["resolutions"]}
    assert "153.92.1.49" in ips and "10.0.0.5" not in ips


def test_build_skips_an_external_ip_with_no_real_domain():
    # An external IP whose only "domains" are empty strings is not a resolution.
    recs = res.build_resolutions({"203.0.113.9": [""], "8.8.8.8": []})
    assert recs == []


# ── CLI panel + CLI/context wiring ──────────────────────────────────────────────

class _Result:
    def __init__(self, dns_resolutions=None):
        self.dns_resolutions = dns_resolutions or {}


class _Event:
    def __init__(self, dst_ip):
        self.dst_ip = dst_ip


def _panel_output(result, events):
    from packetiq.cli import _print_domain_resolutions, ui
    with ui.console.capture() as cap:
        _print_domain_resolutions(result, events)
    return cap.get()


def test_cli_panel_shows_suspicious_resolutions_and_benign_count():
    out = _panel_output(_Result(MAP), [_Event("153.92.1.49")])
    assert "DOMAIN RESOLUTIONS" in out
    assert "whitepepper.su" in out
    assert "holiday-forever.cc" in out
    assert "more external IPs" in out             # benign summarised


def test_cli_panel_silent_when_nothing_resolves():
    assert _panel_output(_Result({}), []).strip() == ""


def test_context_builder_section_uses_event_dst_as_flagged():
    from packetiq.copilot.context_builder import _domain_resolutions
    out = _domain_resolutions(_Result(MAP), [_Event("142.250.1.1")])
    # the flagged benign IP now gets an answer line too
    assert "ANSWER — domain for 142.250.1.1: www.google.com" in out
