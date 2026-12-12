"""
Packet inspection — turn a raw scapy packet into a friendly, structured view:
a one-line summary, a layer/field tree (Wireshark-style), and a hex dump.

Used by the web "Packets" browser and the AI "explain this packet" feature.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import math
import re

from packetiq.utils.helpers import dns_first_question, get_service_name, is_private_ip


def _ips(pkt):
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6
    if pkt.haslayer(IP):
        return pkt[IP].src, pkt[IP].dst
    if pkt.haslayer(IPv6):
        return pkt[IPv6].src, pkt[IPv6].dst
    with contextlib.suppress(Exception):
        from scapy.layers.l2 import Ether
        if pkt.haslayer(Ether):
            return pkt[Ether].src, pkt[Ether].dst
    return "", ""


# HTTP request methods (with trailing space) and the response prefix — used to
# recognise a segment that actually *carries* an HTTP message, the way Wireshark
# does, rather than labelling every packet on port 80 as "HTTP".
_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ",
                 b"PATCH ", b"TRACE ", b"CONNECT ", b"PROPFIND ", b"MKCOL ")
_TLS_VERSIONS = {0x00: "SSL 3.0", 0x01: "TLS 1.0", 0x02: "TLS 1.1",
                 0x03: "TLS 1.2", 0x04: "TLS 1.3"}
_TLS_RECORD_TYPES = {0x14: "Change Cipher Spec", 0x15: "Alert",
                     0x16: "Handshake", 0x17: "Application Data"}
_TLS_HANDSHAKE_TYPES = {
    1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket",
    11: "Certificate", 12: "Server Key Exchange", 13: "Certificate Request",
    14: "Server Hello Done", 15: "Certificate Verify", 16: "Client Key Exchange",
    20: "Finished",
}


def _tcp_payload(pkt) -> bytes:
    """First bytes of the TCP payload (empty for handshake/ACK-only segments)."""
    with contextlib.suppress(Exception):
        from scapy.layers.inet import TCP
        if pkt.haslayer(TCP):
            return bytes(pkt["TCP"].payload)[:64]
    return b""


def _looks_http(payload: bytes) -> bool:
    """True when a TCP segment begins with an HTTP request line or response."""
    return bool(payload) and (payload.startswith(_HTTP_METHODS) or payload[:5] == b"HTTP/")


def _looks_tls(payload: bytes) -> bool:
    """True when a TCP segment begins with a plausible TLS/SSL record header:
    content-type 20-23, legacy version 0x03 0x00-0x04, and a sane record length.
    This mirrors Wireshark's heuristic so port is irrelevant (TLS on any port is
    detected, and a bare SYN/ACK on :443 is *not* mislabelled as TLS)."""
    if len(payload) < 5:
        return False
    ctype, vmaj, vmin = payload[0], payload[1], payload[2]
    if ctype not in _TLS_RECORD_TYPES or vmaj != 0x03 or vmin > 0x04:
        return False
    rec_len = (payload[3] << 8) | payload[4]
    return 0 < rec_len <= 0x4800   # max TLS record ≈ 2^14 + expansion


def _proto_and_ports(pkt):
    """Return (proto_label, sport, dport).

    The protocol label matches what Wireshark shows in its Protocol column: the
    *highest layer actually present in this packet*. A TCP segment is only called
    "HTTP" or "TLS" when its payload really carries that protocol — handshake,
    ACK and keep-alive segments stay "TCP" (regardless of port), and TLS/HTTP on
    non-standard ports is still detected.
    """
    from scapy.layers.dns import DNS
    from scapy.layers.inet import ICMP, TCP, UDP
    sport = dport = None
    proto = pkt.name or "frame"
    if pkt.haslayer(TCP):
        t = pkt["TCP"]; sport, dport = int(t.sport), int(t.dport)
        proto = "TCP"
    elif pkt.haslayer(UDP):
        u = pkt["UDP"]; sport, dport = int(u.sport), int(u.dport)
        proto = "UDP"
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
    elif pkt.haslayer("ARP"):
        proto = "ARP"
    if pkt.haslayer(DNS):
        proto = "DNS"
    elif proto == "TCP":
        payload = _tcp_payload(pkt)
        if _looks_http(payload):
            proto = "HTTP"
        elif _looks_tls(payload) or pkt.haslayer("TLS"):
            proto = "TLS"
    return proto, sport, dport


# Well-known ports → protocol token, so search finds e.g. TLS on a 443 SYN.
_PORT_PROTOCOLS = {
    443: ("tls", "https"), 8443: ("tls", "https"), 80: ("http",), 8080: ("http",),
    53: ("dns",), 22: ("ssh",), 21: ("ftp",), 23: ("telnet",), 25: ("smtp",),
    110: ("pop3",), 143: ("imap",), 389: ("ldap",), 445: ("smb",), 139: ("smb",),
    3389: ("rdp",), 123: ("ntp",), 67: ("dhcp",), 68: ("dhcp",), 161: ("snmp",),
    1883: ("mqtt",), 5060: ("sip",), 3306: ("mysql",), 5432: ("postgres",),
}


def _protocol_tokens(pkt, proto, sport, dport, svc) -> list:
    """All protocol tokens a packet belongs to — used for precise search
    (e.g. 'http' must not match 'https', and 'tls' finds port-443 traffic)."""
    toks: set = set()
    for t in re.split(r"[/\s]+", (proto or "").lower()):
        if t and not t.isdigit():
            toks.add(t)
    with contextlib.suppress(Exception):
        from scapy.layers.inet import TCP, UDP
        if pkt.haslayer(TCP):
            toks.add("tcp")
        if pkt.haslayer(UDP):
            toks.add("udp")
    for port in (sport, dport):
        toks.update(_PORT_PROTOCOLS.get(port, ()))
    if svc:
        toks.add(svc.lower())
    return sorted(toks)


def _tcp_flag_str(pkt) -> str:
    """Wireshark-style flag list for a TCP segment, e.g. 'SYN, ACK'."""
    try:
        raw = str(pkt["TCP"].flags)
    except Exception:
        return ""
    names = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST",
             "P": "PSH", "U": "URG", "E": "ECE", "C": "CWR"}
    return ", ".join(names[c] for c in raw if c in names)


def _tls_info(payload: bytes) -> str:
    """Describe a TLS record like Wireshark: 'TLS 1.2 Client Hello'."""
    ver = _TLS_VERSIONS.get(payload[2], "TLS")
    rec = _TLS_RECORD_TYPES.get(payload[0], "Record")
    if payload[0] == 0x16 and len(payload) >= 6:               # Handshake
        return f"{ver} {_TLS_HANDSHAKE_TYPES.get(payload[5], rec)}"
    return f"{ver} {rec}"


_DNS_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
               16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


def _dns_info(pkt) -> str:
    """Wireshark-like DNS line: 'Standard query 0x1a2b A example.com'."""
    from scapy.layers.dns import DNS
    d = pkt[DNS]
    kind = "Standard query response" if int(getattr(d, "qr", 0)) else "Standard query"
    parts = [kind, f"0x{int(getattr(d, 'id', 0)):04x}"]
    q = dns_first_question(d)
    if q is not None:
        with contextlib.suppress(Exception):
            qtype = _DNS_QTYPES.get(int(q.qtype), str(int(q.qtype)))
            qname = q.qname.decode("latin-1", "replace").rstrip(".")
            parts.append(f"{qtype} {qname}")
    return " ".join(parts)[:120]


def _wireshark_info(pkt, proto, sport, dport) -> str:
    """A concise, Wireshark-like Info string for the packet list."""
    with contextlib.suppress(Exception):
        if proto == "DNS":
            return _dns_info(pkt)
        if proto in ("HTTP", "TLS"):
            payload = _tcp_payload(pkt)
            if proto == "HTTP" and payload:                    # request/status line
                return payload.split(b"\r\n", 1)[0].decode("latin-1", "replace")[:120]
            if proto == "TLS" and payload:
                return _tls_info(payload)
        if proto == "TCP" and sport is not None:
            t = pkt["TCP"]
            flags = _tcp_flag_str(pkt)
            plen = len(bytes(t.payload))
            bits = [f"{sport} → {dport}"]
            if flags:
                bits.append(f"[{flags}]")
            bits.append(f"Seq={t.seq}")
            if "A" in str(t.flags):
                bits.append(f"Ack={t.ack}")
            bits.append(f"Win={t.window} Len={plen}")
            return " ".join(bits)[:120]
    try:
        return pkt.summary()[:160]
    except Exception:
        return proto


def _frame_len(pkt) -> int:
    """On-the-wire length, or 0 when the frame cannot be rebuilt.

    `len(pkt)` re-serialises the packet, which raises on a frame dissected from a
    truncated or corrupt capture. The packet list renders every row through
    `summarize`, so letting that propagate would fail the whole list over one bad
    frame — and it also made `dissect`'s own fallback unreachable.
    """
    try:
        return len(pkt)
    except Exception:  # noqa: BLE001
        return 0


def summarize(pkt, index: int) -> dict:
    """One-line summary row for the packet list."""
    from packetiq.utils.helpers import ts_to_str
    src, dst = _ips(pkt)
    proto, sport, dport = _proto_and_ports(pkt)
    svc = ""
    if dport:
        s = get_service_name(dport)
        svc = s if s != str(dport) else ""
    info = _wireshark_info(pkt, proto, sport, dport)
    ts = float(getattr(pkt, "time", 0.0) or 0.0)
    return {
        "no": index,
        "time": ts,
        "ts_str": ts_to_str(ts) if ts else "",
        "src": f"{src}:{sport}" if (src and sport) else src,
        "dst": f"{dst}:{dport}" if (dst and dport) else dst,
        "proto": proto,
        "service": svc,
        "length": _frame_len(pkt),
        "info": info[:160],
        "protocols": _protocol_tokens(pkt, proto, sport, dport, svc),
    }


def _hexdump(data: bytes, width: int = 16) -> list:
    rows = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        asci = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append({"offset": f"{off:04x}", "hex": hexs, "ascii": asci})
    return rows


def _field_value(layer, fd) -> str:
    try:
        val = layer.getfieldval(fd.name)
        disp = layer.get_field(fd.name).i2repr(layer, val)
    except Exception:
        try:
            disp = repr(layer.getfieldval(fd.name))
        except Exception:
            disp = ""
    disp = str(disp)
    return disp if len(disp) <= 300 else disp[:300] + "…"


def dissect(pkt, index: int = 0) -> dict:
    """Full structured view: summary + layer/field tree + hex dump."""
    from scapy.packet import NoPayload
    layers = []
    layer = pkt
    guard = 0
    while layer is not None and not isinstance(layer, NoPayload) and guard < 64:
        guard += 1
        fields = []
        for fd in getattr(layer, "fields_desc", []) or []:
            fields.append({"name": fd.name, "value": _field_value(layer, fd)})
        layers.append({"name": layer.name, "fields": fields})
        layer = layer.payload
    try:
        raw = bytes(pkt)
    except Exception:
        raw = b""
    return {
        "summary": summarize(pkt, index),
        "layers": layers,
        "hex": _hexdump(raw),
        "length": len(raw),
    }


# ──────────────────────────────────────────────────────────────────────────────
# Analyst brief — a professional, security-oriented view of a single packet,
# fed to the AI "explain this packet" feature. It surfaces the things a SOC
# analyst actually reads a packet for (host roles, TTL/OS fingerprint, port
# direction, payload entropy, decoded app-layer) as clean grounded facts, so the
# model reasons over analysis instead of re-describing raw scapy field names
# (which render ports as obscure service aliases like "ifsf_hb_port").
# ──────────────────────────────────────────────────────────────────────────────

def _entropy(data: bytes) -> float:
    """Shannon entropy (bits/byte, 0–8). High (>7.2) ⇒ encrypted/compressed/random."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _printable_ratio(data: bytes) -> float:
    """Fraction of bytes that are printable ASCII (text vs binary heuristic)."""
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data)


def _ttl_analysis(ttl: int):
    """Map an observed TTL to a likely initial TTL, hop count and OS family.
    Standard stack defaults: 64 (Linux/Unix/macOS/BSD/Android), 128 (Windows),
    255 (network gear / some Unix), 32 (legacy/embedded). Phrased as 'consistent
    with' — TTL is a hint, not proof."""
    for initial, os_family in ((64, "Linux / Unix / macOS / BSD / Android"),
                               (128, "Windows"),
                               (255, "a network device (router/firewall) or some Unix"),
                               (32, "a legacy or embedded stack")):
        if 0 < ttl <= initial:
            return initial, initial - ttl, os_family
    return ttl, 0, "an unusual stack"


def _ip_role(ip: str) -> str:
    # `is_private_ip` already swallows an unparseable address and answers False,
    # so there is nothing left here to guard against.
    if not ip:
        return ""
    return "private / internal (RFC1918)" if is_private_ip(ip) else "public / external"


def _port_role(port: int) -> str:
    """Describe a port the way an analyst reads it — a named service, or the
    IANA range it falls in — instead of scapy's obscure service aliases."""
    if port is None:
        return ""
    svc = get_service_name(port)
    if svc and svc != str(port):
        return f"{port} ({svc})"
    if port < 1024:
        return f"{port} (system/well-known, unassigned here)"
    if port >= 49152:
        return f"{port} (dynamic/ephemeral range — typical client source port)"
    return f"{port} (registered range, no common service)"


def _direction_hint(sport, dport) -> str:
    """Guess client→server direction from which side holds the well-known port."""
    def _serverish(p):
        if p is None:
            return False
        svc = get_service_name(p)
        return p < 1024 or (svc and svc != str(p))
    s_srv, d_srv = _serverish(sport), _serverish(dport)
    if d_srv and not s_srv:
        return "client → server (destination holds the service port)"
    if s_srv and not d_srv:
        return "server → client (source holds the service port)"
    return "direction unclear from ports alone"


def _tls_sni(payload: bytes) -> str:
    """Best-effort SNI (server name) extraction from a TLS ClientHello. Returns
    '' on any malformed/partial record — never raises."""
    try:
        if len(payload) < 45 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""                                   # not a handshake ClientHello
        pos = 43                                        # after record(5)+hs hdr(4)+ver(2)+random(32)
        sid_len = payload[pos]; pos += 1 + sid_len      # session id
        cs_len = (payload[pos] << 8) | payload[pos + 1]; pos += 2 + cs_len   # cipher suites
        comp_len = payload[pos]; pos += 1 + comp_len    # compression methods
        if pos + 2 > len(payload):
            return ""
        ext_total = (payload[pos] << 8) | payload[pos + 1]; pos += 2
        end = min(len(payload), pos + ext_total)
        while pos + 4 <= end:
            etype = (payload[pos] << 8) | payload[pos + 1]
            elen = (payload[pos + 2] << 8) | payload[pos + 3]
            pos += 4
            if etype == 0x0000 and pos + 5 <= len(payload):        # server_name
                name_len = (payload[pos + 3] << 8) | payload[pos + 4]
                start = pos + 5
                return payload[start:start + name_len].decode("latin-1", "replace")
            pos += elen
    except Exception:
        return ""
    return ""


def _full_tcp_payload(pkt) -> bytes:
    with contextlib.suppress(Exception):
        from scapy.layers.inet import TCP
        if pkt.haslayer(TCP):
            return bytes(pkt["TCP"].payload)
    return b""


def _int(v, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _payload_bytes(pkt) -> bytes:
    """Transport payload, falling back to a bare Raw layer."""
    body = _full_tcp_payload(pkt)
    if body:
        return body
    with contextlib.suppress(Exception):
        from scapy.layers.inet import UDP
        if pkt.haslayer(UDP):
            return bytes(pkt["UDP"].payload)
    with contextlib.suppress(Exception):
        from scapy.packet import Raw
        if pkt.haslayer(Raw):
            return bytes(pkt[Raw].load)
    return b""


def _entropy_note(ent: float) -> str:
    if ent >= 7.2:
        return "high — consistent with encrypted, compressed or random data"
    if ent >= 5.0:
        return "medium — mixed binary/text"
    return "low — looks like text or structured/repetitive data"


def analyst_facts(pkt, index: int = 0) -> dict:
    """Deterministic, security-oriented facts about one packet.

    This is the single source of truth for both the AI explainer's fact sheet and
    the UI's evidence panel. Every value is read straight from the packet — no
    interpretation, no invention. Keys are absent (or None) when not applicable.
    """
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    # Rebuild through bytes so scapy fills computed fields (length, ihl, checksums)
    # — captured packets have them, freshly-built ones don't. Harmless if it fails.
    with contextlib.suppress(Exception):
        pkt = pkt.__class__(bytes(pkt))

    proto, sport, dport = _proto_and_ports(pkt)
    f: dict = {
        "index":     index,
        "protocol":  proto,
        "info":      _wireshark_info(pkt, proto, sport, dport),
        "frame_len": len(pkt),
    }

    with contextlib.suppress(Exception):
        from scapy.layers.l2 import Ether
        if pkt.haslayer(Ether):
            f["eth_src"] = pkt[Ether].src
            f["eth_dst"] = pkt[Ether].dst

    if pkt.haslayer(IP):
        ip = pkt[IP]
        i_ttl, hops, os_family = _ttl_analysis(_int(ip.ttl))
        f.update(ip_version="IPv4", src=ip.src, dst=ip.dst,
                 src_role=_ip_role(ip.src), dst_role=_ip_role(ip.dst),
                 ttl=_int(ip.ttl), ttl_initial=i_ttl, hops=hops, os_hint=os_family,
                 ip_len=_int(ip.len), ip_hdr_len=_int(ip.ihl, 5) * 4,
                 ip_id=_int(ip.id), ip_flags=str(ip.flags), ip_frag=_int(ip.frag))
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        f.update(ip_version="IPv6", src=ip6.src, dst=ip6.dst,
                 src_role=_ip_role(ip6.src), dst_role=_ip_role(ip6.dst),
                 hop_limit=_int(ip6.hlim))

    if pkt.haslayer(TCP):
        t = pkt[TCP]
        f.update(transport="TCP", sport=sport, dport=dport,
                 sport_desc=_port_role(sport), dport_desc=_port_role(dport),
                 direction=_direction_hint(sport, dport),
                 tcp_flags=_tcp_flag_str(pkt) or str(t.flags),
                 seq=_int(t.seq), ack=_int(t.ack), window=_int(t.window))
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        f.update(transport="UDP", sport=sport, dport=dport,
                 sport_desc=_port_role(sport), dport_desc=_port_role(dport),
                 direction=_direction_hint(sport, dport), udp_len=_int(u.len))
    elif pkt.haslayer(ICMP):
        ic = pkt[ICMP]
        f.update(transport="ICMP", icmp_type=_int(ic.type), icmp_code=_int(ic.code))

    # Application layer
    if proto == "DNS":
        f["app_decoded"] = _dns_info(pkt)
    elif proto in ("HTTP", "TLS"):
        head = _tcp_payload(pkt)
        if proto == "HTTP":
            f["app_decoded"] = "HTTP — " + head.split(b"\r", 1)[0].decode("latin-1", "replace")[:120]
        else:
            f["app_decoded"] = _tls_info(head)
            sni = _tls_sni(_full_tcp_payload(pkt))
            if sni:
                f["sni"] = sni

    # Payload character — entropy separates encrypted/compressed from plaintext.
    body = _payload_bytes(pkt)
    if body:
        sample = body[:2048]
        ent = _entropy(sample)
        f.update(payload_size=len(body),
                 entropy=round(ent, 2),
                 entropy_note=_entropy_note(ent),
                 printable_pct=round(_printable_ratio(sample) * 100),
                 payload_hex=" ".join(f"{b:02x}" for b in body[:24]),
                 payload_ascii="".join(chr(b) if 32 <= b < 127 else "." for b in body[:48]))
    else:
        f["payload_size"] = 0
    return f


def analyst_brief(pkt, index: int = 0) -> str:
    """The packet fact sheet as plain text, for the AI explainer's context."""
    f = analyst_facts(pkt, index)
    lines = [
        f"PACKET #{f['index']}",
        f"Wireshark protocol: {f['protocol']}",
        f"Info: {f['info']}",
        f"Frame length: {f['frame_len']} bytes",
        "",
    ]

    if f.get("eth_src"):
        lines += ["ETHERNET",
                  f"  Source MAC: {f['eth_src']}",
                  f"  Dest MAC:   {f['eth_dst']}", ""]

    if f.get("ip_version") == "IPv4":
        lines += [
            "NETWORK (IPv4)",
            f"  Source IP:      {f['src']}  [{f['src_role']}]",
            f"  Destination IP: {f['dst']}  [{f['dst_role']}]",
            f"  TTL:            {f['ttl']}  (likely initial {f['ttl_initial']}, "
            f"~{f['hops']} hops away; consistent with {f['os_hint']})",
            f"  Total length:   {f['ip_len']} bytes, header {f['ip_hdr_len']} bytes",
            f"  IP ID:          {f['ip_id']}   Flags: {f['ip_flags']}   Frag offset: {f['ip_frag']}",
            "",
        ]
    elif f.get("ip_version") == "IPv6":
        lines += ["NETWORK (IPv6)",
                  f"  Source IP:      {f['src']}  [{f['src_role']}]",
                  f"  Destination IP: {f['dst']}  [{f['dst_role']}]",
                  f"  Hop limit:      {f['hop_limit']}", ""]

    if f.get("transport") == "TCP":
        lines += [
            "TRANSPORT (TCP)",
            f"  Source port:      {f['sport_desc']}",
            f"  Destination port: {f['dport_desc']}",
            f"  Likely role:      {f['direction']}",
            f"  Flags:            {f['tcp_flags']}",
            f"  Seq: {f['seq']}   Ack: {f['ack']}   Window: {f['window']}",
            "",
        ]
    elif f.get("transport") == "UDP":
        lines += [
            "TRANSPORT (UDP)",
            f"  Source port:      {f['sport_desc']}",
            f"  Destination port: {f['dport_desc']}",
            f"  Likely role:      {f['direction']}",
            f"  Length:           {f['udp_len']} bytes",
            "",
        ]
    elif f.get("transport") == "ICMP":
        lines += ["TRANSPORT (ICMP)",
                  f"  Type: {f['icmp_type']}   Code: {f['icmp_code']}", ""]

    if f.get("app_decoded"):
        lines += ["APPLICATION", f"  Decoded: {f['app_decoded']}"]
        if f.get("sni"):
            lines.append(f"  TLS SNI (server name requested): {f['sni']}")
        lines.append("")

    if f.get("payload_size"):
        lines += [
            "PAYLOAD",
            f"  Size: {f['payload_size']} bytes",
            f"  Printable ASCII: {f['printable_pct']}%",
            f"  Shannon entropy: {f['entropy']:.2f} / 8.00  ({f['entropy_note']})",
            f"  First bytes (hex): {f['payload_hex']}",
            f"  ASCII preview: {f['payload_ascii']}",
            "",
        ]
    else:
        lines += ["PAYLOAD", "  No transport payload (control segment — e.g. TCP handshake/ACK).", ""]

    return "\n".join(lines)[:4000]


# Tokens treated as protocol filters (exact, not substring) so 'http' ≠ 'https'.
_PROTO_KEYWORDS = {
    "http", "https", "tls", "ssl", "dns", "tcp", "udp", "icmp", "arp", "ssh", "ftp",
    "telnet", "smtp", "pop3", "imap", "ldap", "smb", "rdp", "ntp", "dhcp", "snmp",
    "mqtt", "sip", "mysql", "postgres", "quic",
}
_TLS_GROUP = {"tls", "ssl", "https"}


# AND semantics means a real search is a handful of terms; beyond that the
# result set is empty by construction. The cost is tokens x packets, and
# `_iter_packets` scans up to 200,000 of them, so an unbounded token count was
# a free way to burn server CPU: measured 0.4us/packet for one token but
# 644us/packet for 50,000 — about 129 seconds of work for a single
# `/api/packets?q=` request, and a URL holds that many single-character tokens
# comfortably.
_MAX_QUERY_TOKENS = 32
# The string is sliced *before* lowering and splitting, because the split is
# itself proportional to the query length and runs once per packet: capping
# only the token count still cost 174us/packet on a 50,000-token query, since
# every packet re-split the whole thing. 512 characters is a generous search box.
_MAX_QUERY_CHARS = 512


# Smart/curly quotes are accepted as plain quotes (Wireshark 4.6-style
# tolerance), so a phrase pasted from a document or chat still parses.
_SMART_QUOTES = {"“": '"', "”": '"', "‘": "'", "’": "'"}
# A token is a double/single-quoted phrase (kept whole, spaces and all) or a
# run of non-whitespace.
_QUERY_TOKEN_RE = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')


def _tokenize_query(q: str) -> list:
    """Split a filter into (value, quoted) tokens, keeping quoted phrases whole."""
    for ch, repl in _SMART_QUOTES.items():
        if ch in q:
            q = q.replace(ch, repl)
    toks = []
    for m in _QUERY_TOKEN_RE.findall(q)[:_MAX_QUERY_TOKENS]:
        if len(m) >= 2 and m[0] == m[-1] and m[0] in ('"', "'"):
            toks.append((m[1:-1], True))   # quoted phrase → literal substring
        elif m:
            toks.append((m, False))
    return toks


@functools.lru_cache(maxsize=256)
def _parse_query(q: str) -> tuple:
    """
    Parse a filter string into OR-groups of (value, quoted, negate) AND-terms.

    ``and`` / ``or`` / ``not`` (and ``!``) are case-insensitive operators unless
    quoted; precedence is OR-of-ANDs, so ``tcp and 443 or arp`` reads as
    ``(tcp AND 443) OR arp``.  Cached because /api/packets evaluates the same
    query against every packet in the capture.
    """
    groups: list = [[]]
    negate = False
    for value, quoted in _tokenize_query(q):
        low = value.lower()
        if not quoted and low == "or":
            groups.append([])
            negate = False
            continue
        if not quoted and low == "and":
            continue                       # implicit AND; operator is a no-op
        if not quoted and low in ("not", "!"):
            negate = True
            continue
        neg = negate
        negate = False
        if not quoted and value.startswith("!") and len(value) > 1:
            neg = not neg                  # inline negation, e.g. !arp
            value = value[1:]
            low = value.lower()
        groups[-1].append((low, quoted, neg))
    return tuple(tuple(g) for g in groups if g)   # immutable, drop empty groups


def matches(summary: dict, q: str) -> bool:
    """
    Search a packet summary with a small, Wireshark-style filter language.

    Tokens are ANDed by default; ``and`` / ``or`` / ``not`` / ``!`` are
    case-insensitive operators (``http or dns``, ``tcp and 443``, ``not arp``),
    with OR-of-AND precedence.  Protocol keywords (http, tls, dns…) match the
    packet's protocol set *exactly* — so 'http' matches HTTP but not HTTPS and
    'tls' finds port-443 traffic.  A "quoted phrase" (straight or curly quotes)
    is a literal substring over the addresses / info text, even if it contains
    spaces or looks like a keyword.
    """
    if not q or not q.strip():
        return True
    groups = _parse_query(q[:_MAX_QUERY_CHARS])
    if not groups:                         # query was only operators / blanks
        return True
    protos = set(summary.get("protocols") or [])
    hay = " ".join(str(summary.get(k, "")) for k in
                   ("src", "dst", "proto", "service", "info")).lower()

    def _ok(low, quoted, neg):
        if not quoted and low in _PROTO_KEYWORDS:
            want = _TLS_GROUP if low in _TLS_GROUP else {low}
            res = bool(want & protos)
        else:
            res = low in hay
        return (not res) if neg else res

    # A packet matches when ANY OR-group has ALL its AND-terms satisfied.
    return any(all(_ok(*term) for term in group) for group in groups)


# ── Field-value plots (Wireshark-style IO graph + distributions) ───────────────
def dns_qname_len(pkt) -> int | None:
    """Length of a DNS packet's first query name, for field-value plots. Returns
    None when the packet is not DNS or carries no question — long query names are
    the classic DNS-tunnelling tell, so this is worth graphing on its own."""
    try:
        from scapy.layers.dns import DNS
        if not pkt.haslayer(DNS):
            return None
        q = dns_first_question(pkt[DNS])
        if q is None:
            return None
        name = q.qname.decode("latin-1", "replace").rstrip(".")
        return len(name)
    except Exception:
        return None


# Fixed, meaningful bins so a plot of one capture is comparable with the next.
_SIZE_BINS = [(0, 99), (100, 299), (300, 599), (600, 1199), (1200, 1513), (1514, 1 << 30)]
_SIZE_LABELS = ["0-99", "100-299", "300-599", "600-1199", "1200-1513", "1514+"]
_QLEN_BINS = [(0, 15), (16, 30), (31, 50), (51, 100), (101, 1 << 30)]
_QLEN_LABELS = ["0-15", "16-30", "31-50", "51-100", "100+"]
_PLOT_TIME_BUCKETS = 60


def _histogram(values: list, bins: list, labels: list) -> list:
    counts = [0] * len(bins)
    for v in values:
        for i, (lo, hi) in enumerate(bins):
            if lo <= v <= hi:
                counts[i] += 1
                break
    return [{"x": lab, "count": c} for lab, c in zip(labels, counts, strict=False)]


def build_plot_data(rows: list) -> dict:
    """Aggregate per-packet ``(time, length, dns_qlen|None)`` tuples into the three
    field-value plots the inspector draws: throughput over capture time, the
    packet-size distribution, and the DNS query-length distribution. Pure and
    deterministic — every number is a straight count of the packets handed in."""
    if not rows:
        return {"total": 0, "bucket_secs": 0.0, "throughput": [],
                "size_hist": [], "dns_qlen_hist": []}

    times = [t for t, _ln, _q in rows if t]
    span = (max(times) - min(times)) if times else 0.0
    t0 = min(times) if times else 0.0
    bucket_secs = max(1.0, span / _PLOT_TIME_BUCKETS) if span > 0 else 1.0

    tput: dict = {}
    for t, ln, _q in rows:
        b = int((t - t0) / bucket_secs) if (t and span > 0) else 0
        slot = tput.setdefault(b, [0, 0])
        slot[0] += 1
        slot[1] += ln or 0
    throughput = [{"t": round(b * bucket_secs, 3), "packets": v[0], "bytes": v[1]}
                  for b, v in sorted(tput.items())]

    size_hist = _histogram([ln or 0 for _t, ln, _q in rows], _SIZE_BINS, _SIZE_LABELS)
    qlens = [q for _t, _ln, q in rows if q is not None]
    dns_qlen_hist = _histogram(qlens, _QLEN_BINS, _QLEN_LABELS) if qlens else []

    return {"total": len(rows), "bucket_secs": round(bucket_secs, 3),
            "throughput": throughput, "size_hist": size_hist, "dns_qlen_hist": dns_qlen_hist}


# ── Follow Stream (Wireshark-style conversation reassembly) ────────────────────
_STREAM_MAX_BYTES = 64 * 1024   # cap per direction, so one response stays bounded


def stream_endpoints(pkt):
    """``(proto, (ip, port), (ip, port))`` for a TCP/UDP packet in source→dest
    order, or ``None`` when the packet is not a TCP/UDP conversation over IP.
    Keyed by the *transport* layer, so an HTTP or TLS segment is still recognised
    as part of its TCP stream (unlike the application label from summarize())."""
    from scapy.layers.inet import TCP, UDP
    src, dst = _ips(pkt)
    if not src or not dst:
        return None
    if pkt.haslayer(TCP):
        t = pkt["TCP"]
        return "TCP", (src, int(t.sport)), (dst, int(t.dport))
    if pkt.haslayer(UDP):
        u = pkt["UDP"]
        return "UDP", (src, int(u.sport)), (dst, int(u.dport))
    return None


def _stream_key(a, b):
    """Direction-independent conversation key: the two endpoints sorted, so both
    halves of a flow collapse to one key."""
    return tuple(sorted((a, b)))


def _full_payload(pkt, proto: str) -> bytes:
    with contextlib.suppress(Exception):
        return bytes(pkt["TCP" if proto == "TCP" else "UDP"].payload)
    return b""


def _seq_of(pkt) -> int | None:
    with contextlib.suppress(Exception):
        return int(pkt["TCP"].seq)
    return None


def _printable(data: bytes) -> str:
    """Bytes as text for the stream view: printable ASCII plus tab/CR/LF kept, any
    other byte shown as '.', exactly as Wireshark's Follow-Stream ASCII mode does."""
    return "".join(chr(b) if (32 <= b < 127 or b in (9, 10, 13)) else "." for b in data)


def build_stream(segments: list, *, max_bytes: int = _STREAM_MAX_BYTES) -> dict:
    """Assemble payload-bearing ``segments`` into an alternating client/server
    dialogue.  Each segment is ``{"dir": "c2s"|"s2c", "seq": int|None,
    "order": int, "data": bytes}``.  Exact TCP retransmissions (a ``(seq, len)``
    already seen in that direction) are dropped, consecutive same-direction
    payloads merge into one chunk, and each direction is capped at ``max_bytes``.
    Pure and deterministic — no network, no clock, every byte comes from the
    segments handed in."""
    if not segments:
        return {"chunks": [], "c2s_bytes": 0, "s2c_bytes": 0,
                "packets": 0, "truncated": False}

    seen: dict = {"c2s": set(), "s2c": set()}
    totals = {"c2s": 0, "s2c": 0}
    kept: list = []
    truncated = False
    for s in segments:
        data = s.get("data") or b""
        if not data:
            continue
        d = s["dir"]
        seq = s.get("seq")
        if seq is not None:
            k = (seq, len(data))
            if k in seen[d]:                 # exact retransmission — already have it
                continue
            seen[d].add(k)
        room = max_bytes - totals[d]
        if len(data) > room:
            data = data[:room]
            truncated = True
        if not data:                         # this direction is already full
            continue
        totals[d] += len(data)
        if kept and kept[-1][0] == d:        # merge into the current same-side run
            kept[-1][1].append(data)
        else:
            kept.append((d, [data]))

    chunks, payload_packets = [], 0
    for d, buf in kept:
        blob = b"".join(buf)
        payload_packets += len(buf)
        chunks.append({"dir": d, "bytes": len(blob), "text": _printable(blob),
                       "b64": base64.b64encode(blob).decode("ascii")})
    return {"chunks": chunks, "c2s_bytes": totals["c2s"], "s2c_bytes": totals["s2c"],
            "packets": payload_packets, "truncated": truncated}


def follow_stream(packets, index: int, *, max_bytes: int = _STREAM_MAX_BYTES):
    """Reassemble the conversation that the packet at ``index`` belongs to.
    ``packets`` is an iterable of ``(idx, scapy_pkt)``.  Returns the Follow-Stream
    view (see :func:`build_stream`) with proto/client/server attached, or ``None``
    when the index is not a TCP/UDP packet in the capture.  The client is the
    endpoint that sent the first segment of the flow (the SYN side in a normal
    capture)."""
    members: list = []
    tkey = None
    for idx, pkt in packets:
        ep = stream_endpoints(pkt)
        if ep is None:
            continue
        proto, a, b = ep
        key = (proto, _stream_key(a, b))
        members.append((idx, proto, a, b, pkt, key))
        if idx == index:
            tkey = key
    if tkey is None:
        return None
    mine = sorted((m for m in members if m[5] == tkey), key=lambda m: m[0])
    _idx, proto, client_ep, server_ep, _pkt, _k = mine[0]
    segs = [{"dir": "c2s" if a == client_ep else "s2c",
             "seq": _seq_of(pkt) if p == "TCP" else None,
             "order": idx, "data": _full_payload(pkt, p)}
            for idx, p, a, _b, pkt, _k in mine]
    view = build_stream(segs, max_bytes=max_bytes)
    view.update({"proto": proto, "index": index,
                 "client": f"{client_ep[0]}:{client_ep[1]}",
                 "server": f"{server_ep[0]}:{server_ep[1]}"})
    return view
