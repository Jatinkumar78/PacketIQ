"""
File carving + hash reputation.

Reassembles TCP streams (ordering segments by sequence number), carves files
transferred over HTTP and FTP-DATA, identifies them by magic bytes, SHA-256s
them, and checks the hash against the bundled MalwareBazaar feed.

Findings:
  - MALICIOUS_FILE (CRITICAL) — carved file's SHA-256 is in the malware feed
  - MALICIOUS_FILE (MEDIUM)   — executable (PE/ELF/Mach-O) transferred over
                                cleartext HTTP (worth reviewing; hash provided)

It also publishes a structured inventory of every carved file (name, URL, type,
size, MD5/SHA-1/SHA-256, who downloaded it from where) through `summary()`, so
the copilot can answer "what is the SHA-256 of the EXE from host:port" as fact
rather than reason toward it, and the CLI and web panels show the same list.

Two things a port list and a naive reassembler got wrong, both fixed here:

  * **The server port need not be well known.** An EXE in a real incident was
    served over plain HTTP on tcp/9000 (MinIO), which a {80, 8080, …} filter
    dropped — the same evasion the NetSupport round showed. HTTP is now learned
    from the message framing (a request line, or a `HTTP/` status line), so a
    download on any port is carved; the well-known ports stay a fast path.
  * **Ethernet padding is not TCP payload.** A bare ACK shorter than 60 bytes is
    padded to the minimum, and scapy surfaces that padding as bytes at the
    stream's own first sequence number. Taken as payload it overlapped and
    truncated the genuine `HTTP/1.1 200 OK` line, so nothing parsed. `_tcp_payload`
    strips the trailing `Padding` layer, the same bytes the receiver's stack
    ignores.

Runs as part of the shared raw-packet PCAP pass reading full payloads (the main
parser keeps only the first bytes of each packet, which is too little for
multi-KB files).
"""

import hashlib
import re
from collections import defaultdict
from datetime import UTC, datetime

from scapy.all import PcapReader
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.packet import NoPayload, Padding

from packetiq.detection.models import DetectionEvent, EventType, Severity
from packetiq.utils.helpers import is_private_ip

_HTTP_PORTS = {80, 8080, 8000, 8888}
_FTP_DATA_PORTS = {20}
_MAX_STREAM_BYTES = 8 * 1024 * 1024     # cap reassembly per flow (8 MB)
# Distinct flows tracked at once. Each accumulator already caps the bytes it
# reassembles *per flow*, but nothing capped the number of flows, and the
# per-flow bookkeeping is the amplifier: measured at 740 bytes per flow with
# minimal payloads, so a ~100 MB capture of a million tiny packets on these
# ports cost ~705 MB before any payload was stored. Capping the flow count
# bounds that; new flows past the cap are ignored and counted in
# `skipped_flows`, flows already being reassembled are unaffected.
#
# Set high enough that reaching it is already an extraordinary capture, so this
# is a backstop against exhaustion rather than a routine truncation.
_MAX_FLOWS = 200_000
_MIN_FILE_BYTES = 64
_MAX_FILES = 200             # carved-file records returned in the summary

# magic bytes -> (file type, is_executable)
_MAGIC = [
    (b"MZ",            "PE/EXE (Windows)", True),
    (b"\x7fELF",       "ELF (Linux)",      True),
    (b"\xfe\xed\xfa",  "Mach-O (macOS)",   True),
    (b"\xcf\xfa\xed\xfe", "Mach-O (macOS)", True),
    (b"%PDF",          "PDF",              False),
    (b"PK\x03\x04",    "ZIP/Office/JAR",   False),
    (b"Rar!\x1a\x07",  "RAR archive",      False),
    (b"\x1f\x8b",      "GZIP",             False),
    (b"\xd0\xcf\x11\xe0", "MS Office (OLE)", False),
    (b"\x89PNG\r\n\x1a\n", "PNG image",    False),
    (b"\xff\xd8\xff",  "JPEG image",       False),
    (b"\x4d\x5a",      "PE/EXE (Windows)", True),
]

# How far into a carved file to scan for embedded strings and metadata — enough
# to cover a header and a document's info block, bounded so a large binary does
# not cost a full scan.
_META_SCAN = 64 * 1024

_URL_IN_FILE = re.compile(rb"https?://[^\s\"'<>)\]]{4,2048}")
_PDF_TITLE = re.compile(rb"/Title\s*\(([^)\r\n]{1,200})\)")
_PDF_AUTHOR = re.compile(rb"/Author\s*\(([^)\r\n]{1,200})\)")
_PNG_TEXT = re.compile(rb"tEXt([\x20-\x7e]{1,79})\x00([\x20-\x7e]{0,255})")

# HTTP request line (METHOD SP target SP HTTP/1.x), used to learn which server
# endpoint speaks HTTP — so a download on a non-standard port is still carved —
# and to recover the requested filename and URL for the carved file.
_REQUEST_METHODS = (b"GET", b"POST", b"PUT", b"HEAD", b"OPTIONS", b"PATCH", b"DELETE", b"TRACE")
_REQ_LINE = re.compile(rb"^(GET|POST|PUT|HEAD|OPTIONS|PATCH|DELETE|TRACE) (\S+) HTTP/1\.[01]$")
_HOST_RE = re.compile(rb"\r\nHost:[ \t]*([^\r\n]+)", re.I)
_CTYPE_RE = re.compile(rb"\r\nContent-Type:[ \t]*([^\r\n;]+)", re.I)


class FileCarverAccumulator:
    """Collects server→client TCP segments over a single PCAP pass, then reassembles
    and carves files in finalize(). `feed(pkt)` filters internally, so this can share
    one PcapReader loop with other packet-level detectors."""

    def __init__(self) -> None:
        # flow direction key (src, sport, dst, dport) -> list[(seq, payload)]
        self.segments: dict[tuple, list] = defaultdict(list)
        self.sizes: dict[tuple, int] = defaultdict(int)
        self.meta: dict[tuple, dict] = {}
        self.skipped_flows = 0
        # Reassembled streams whose content no parser recognised → UNSUPPORTED in
        # the reconstruction summary. Counted here, not carved into a file record.
        self.unidentified = 0
        # Server endpoints (ip, port) seen speaking HTTP, learned from request and
        # response framing, so a download on ANY port is reassembled — not only the
        # well-known ones a static list would allow.
        self.http_servers: set[tuple] = set()
        # Download flow key -> the HTTP request that asked for it, so the carved
        # file carries its real name and source URL.
        self.requests: dict[tuple, dict] = {}
        self._carved: tuple[list, list] | None = None

    def feed(self, pkt) -> None:
        if not pkt.haslayer(TCP):
            return
        if pkt.haslayer(IP):
            src, dst = pkt[IP].src, pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src, dst = pkt[IPv6].src, pkt[IPv6].dst
        else:
            return
        tcp = pkt[TCP]
        payload = _tcp_payload(pkt)
        if not payload:
            return

        # Learn HTTP endpoints from the framing, independent of port. A request
        # (client→server) names the server endpoint and the file it asks for; a
        # response status line (server→client) names the server endpoint.
        req = _parse_request(payload, dst, tcp.dport)
        if req:
            self.http_servers.add((dst, tcp.dport))
            self.requests.setdefault((dst, tcp.dport, src, tcp.sport), req)
        elif payload.startswith(b"HTTP/"):
            self.http_servers.add((src, tcp.sport))

        # Collect only the download (server→client) direction: a known file port,
        # or an endpoint we have seen serve HTTP. A genuine request is never
        # collected here — its source is the client, not a learned server — so
        # recording the request above does not pull the request body into a flow.
        if not ((src, tcp.sport) in self.http_servers
                or tcp.sport in _HTTP_PORTS
                or tcp.sport in _FTP_DATA_PORTS):
            return

        key = (src, tcp.sport, dst, tcp.dport)
        if key not in self.segments and len(self.segments) >= _MAX_FLOWS:
            self.skipped_flows += 1
            return
        if self.sizes[key] >= _MAX_STREAM_BYTES:
            return
        self.segments[key].append((int(tcp.seq), payload))
        self.sizes[key] += len(payload)
        self.meta.setdefault(key, {"ts": float(pkt.time)})

    def finalize(self) -> list[DetectionEvent]:
        return self._ensure_carved()[1]

    def summary(self) -> dict:
        """Structured inventory of the carved files for the copilot and the panels:
        each file's name, URL, type, size, hashes and who downloaded it from where.
        Shares one carve with `finalize()`, so the events and the inventory agree."""
        return {"files": self._ensure_carved()[0], "skipped_flows": self.skipped_flows,
                "unidentified": self.unidentified}

    def _ensure_carved(self) -> tuple[list, list]:
        if self._carved is not None:
            return self._carved

        events: list[DetectionEvent] = []
        records: list[dict] = []
        seen_hashes: set = set()
        seen_yara: set = set()

        store = _load_store()
        from packetiq.detection import yara_scan
        from packetiq.forensics import analyze_bytes
        yara_on = yara_scan.available()

        for key, segs in self.segments.items():
            stream = _reassemble(segs)
            if len(stream) < _MIN_FILE_BYTES:
                continue
            src, sport, dst, dport = key
            ts = self.meta.get(key, {}).get("ts", 0.0)

            # ── YARA over the reassembled stream (first 512 KB) ─────────────
            if yara_on:
                for hit in yara_scan.scan_bytes(stream[:512 * 1024]):
                    k = (src, dst, hit["rule"])
                    if k in seen_yara:
                        continue
                    seen_yara.add(k)
                    try:
                        sev = Severity[hit["severity"]]
                    except KeyError:
                        sev = Severity.HIGH
                    events.append(_event(
                        sev, dst, src, sport,
                        f"YARA rule '{hit['rule']}' matched traffic from {src} — {hit['description']}",
                        {"yara_rule": hit["rule"], "description": hit["description"],
                         "tags": hit["tags"], "server": src},
                        ts,
                    ))

            is_http = sport in _HTTP_PORTS or (src, sport) in self.http_servers
            body = _http_body(stream) if is_http else stream
            if not body or len(body) < _MIN_FILE_BYTES:
                continue

            ftype, is_exe = _identify(body)
            if ftype is None:
                self.unidentified += 1   # reassembled bytes we cannot identify
                continue

            hashes = _file_hashes(body)
            sha = hashes["sha256"]
            if sha in seen_hashes:
                continue
            seen_hashes.add(sha)

            rep = store.lookup_hash(sha) if store else None
            client = dst   # server is src here (download direction)
            req = self.requests.get(key) or {}
            ctype = _response_content_type(stream) if is_http else ""
            # Completeness signals for the reconstruction layer: the length the
            # server declared (if any) and whether this flow hit the reassembly cap.
            declared_length = _response_content_length(stream) if is_http else None
            capped = self.sizes.get(key, 0) >= _MAX_STREAM_BYTES
            artifacts = _file_artifacts(body, ftype)
            # File forensics (3.0 Phase 3): entropy, MIME and — for a PE — its
            # structure (sections, imports, signing-table), from the body in hand.
            forensics = analyze_bytes(body, ftype)

            records.append({
                "name": req.get("filename", ""),
                "url": req.get("url", ""),
                "file_type": ftype,
                "is_executable": is_exe,
                "size": len(body),
                "client": client,
                "server": src,
                "server_port": sport,
                "content_type": ctype,
                "declared_length": declared_length,
                "capped": capped,
                "forensics": forensics,
                "first_seen": ts,
                "first_seen_utc": _utc(ts),
                "malicious": bool(rep),
                "malware_label": rep.label if rep else "",
                "malware_source": rep.source if rep else "",
                **hashes,
                **artifacts,
            })

            # Full hash set + embedded strings + document/image metadata, so a
            # flagged file carries everything a threat-intel lookup or a provenance
            # question needs, not just one digest. The name/URL from the request
            # make it the exact file an analyst reads off the alert.
            base = {"file_type": ftype, "size": len(body), "server": src,
                    **hashes, **artifacts}
            if req.get("filename"):
                base["name"] = req["filename"]
            if req.get("url"):
                base["url"] = req["url"]
            if ctype:
                base["content_type"] = ctype
            if rep:
                events.append(_event(
                    Severity.CRITICAL, client, src, sport,
                    f"Known-malicious file downloaded from {src} — {rep.label} "
                    f"({ftype}, {len(body):,} bytes)",
                    {**base, "source": rep.source, "label": rep.label},
                    ts,
                ))
            elif is_exe and not is_private_ip(src):
                events.append(_event(
                    Severity.MEDIUM, client, src, sport,
                    f"Executable file transfer over cleartext from {src} "
                    f"({ftype}, {len(body):,} bytes) — review SHA-256",
                    base,
                    ts,
                ))

        # Malicious first, then executables, then by time — the order a reviewer
        # reads them, and stable so the panels and the copilot list them alike.
        records.sort(key=lambda r: (not r["malicious"], not r["is_executable"], r["first_seen"]))
        self._carved = (records[:_MAX_FILES], events)
        return self._carved


def analyze(pcap_path: str) -> list[DetectionEvent]:
    acc = FileCarverAccumulator()
    try:
        with PcapReader(pcap_path) as reader:
            for pkt in reader:
                acc.feed(pkt)
    except Exception:
        return []
    return acc.finalize()


def _load_store():
    try:
        from packetiq.enrichment.feeds import load_store
        return load_store()
    except Exception:
        return None


def _tcp_payload(pkt) -> bytes:
    """The TCP segment's real payload, with Ethernet frame padding removed.

    A frame shorter than 60 bytes (a bare ACK, a keep-alive) is padded to the
    minimum, and scapy attaches that padding as a trailing `Padding` layer under
    TCP. Counted as payload, those bytes sit at the stream's own first sequence
    number and, sorted alongside the real first data segment, truncated the
    genuine `HTTP/1.1 200 OK` line so the response no longer parsed and the file
    was never carved. Stripping the padding leaves only what TCP delivered — the
    same bytes the receiving host's stack passes to the application.
    """
    tcp = pkt.getlayer(TCP)
    if tcp is None:
        return b""
    payload = tcp.payload
    if isinstance(payload, NoPayload):
        return b""
    data = bytes(payload)
    pad = payload.getlayer(Padding)
    if pad is not None:
        pad_len = len(bytes(pad))
        if pad_len >= len(data):
            return b""
        if pad_len:
            data = data[:-pad_len]
    return data


def _parse_request(payload: bytes, server_ip: str, server_port: int) -> dict | None:
    """Parse an HTTP request line (and Host header) into the carved file's name and
    URL, or None when the payload is not a request. Cheap to reject: the first byte
    must begin an HTTP method."""
    if not payload.startswith(_REQUEST_METHODS):
        return None
    first = payload.split(b"\r\n", 1)[0]
    m = _REQ_LINE.match(first)
    if not m:
        return None
    path = m.group(2).decode("latin-1", "replace")
    host_m = _HOST_RE.search(payload[:4096])
    host = host_m.group(1).decode("latin-1", "replace").strip() if host_m else f"{server_ip}:{server_port}"
    name = path.rsplit("/", 1)[-1].split("?", 1)[0]
    url = path if path.startswith(("http://", "https://")) else f"http://{host}{path}"
    return {"method": m.group(1).decode(), "path": path, "host": host,
            "filename": name, "url": url}


def _response_content_type(stream: bytes) -> str:
    """The Content-Type of the first HTTP response in the stream, or ""."""
    sep = stream.find(b"\r\n\r\n")
    head = stream[:sep] if sep != -1 else stream[:4096]
    m = _CTYPE_RE.search(head)
    return m.group(1).decode("latin-1", "replace").strip() if m else ""


def _response_content_length(stream: bytes) -> int | None:
    """The byte count the first HTTP response declared in ``Content-Length``, or
    ``None`` when the stream is not HTTP or declared no length. The reconstruction
    layer compares it against the bytes actually carved to tell a complete download
    from a truncated one."""
    if not stream.startswith(b"HTTP/"):
        return None
    sep = stream.find(b"\r\n\r\n")
    head = (stream[:sep] if sep != -1 else stream).lower()
    idx = head.find(b"content-length:")
    if idx == -1:
        return None
    try:
        return int(head[idx + 15:].split(b"\r\n", 1)[0].strip())
    except ValueError:
        return None


def _utc(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OverflowError, OSError):
        return ""


def _reassemble(segs: list) -> bytes:
    """Order TCP segments by sequence number and concatenate (best-effort).

    Sequence numbers are compared as 32-bit serial numbers (RFC 1982), not as
    plain integers. A TCP initial sequence number is random, so a stream whose
    ISN sits near 2**32 wraps through zero within a few kilobytes — well inside
    the 8 MB this carver collects. Sorting the raw values then placed the
    wrapped tail of the file first: the reassembled bytes came out scrambled, so
    the magic was no longer at offset 0, `_identify` returned None, and the
    download was never hashed, reputation-checked or YARA-scanned. A server
    picks its own ISN, so that was an evasion rather than a rare mis-assembly —
    a cleartext PE/EXE transfer went from detected to invisible purely by
    choosing where the sequence space wrapped.

    Offsets are signed distances from the first segment *as captured*, which
    also keeps a late-arriving earlier segment ahead of its successors instead
    of 4 GB behind them. At one offset the longer segment is taken first, so a
    short spurious segment (a padding frame, a keep-alive) sharing the real
    first byte's sequence number becomes a contained overlap and is dropped,
    rather than truncating the genuine data that starts there.
    """
    base = segs[0][0] if segs else 0

    def _offset(seq: int) -> int:
        return ((seq - base + 2 ** 31) % 2 ** 32) - 2 ** 31

    ordered = sorted(((_offset(seq), payload) for seq, payload in segs),
                     key=lambda s: (s[0], -len(s[1])))
    out = bytearray()
    last_end = None
    for start, payload in ordered:
        if last_end is None:
            out += payload
            last_end = start + len(payload)
            continue
        if start == last_end:
            out += payload
            last_end = start + len(payload)
        elif start > last_end:
            out += payload          # gap (missing segment) — append anyway
            last_end = start + len(payload)
        else:
            # overlap / retransmit: append only the new tail
            overlap = last_end - start
            if overlap < len(payload):
                out += payload[overlap:]
                last_end = start + len(payload)
    return bytes(out)


def _http_body(stream: bytes) -> bytes | None:
    """Return the body of the first HTTP response in the stream."""
    if not stream.startswith(b"HTTP/"):
        return None
    sep = stream.find(b"\r\n\r\n")
    if sep == -1:
        return None
    headers = stream[:sep].lower()
    body = stream[sep + 4:]
    # honor Content-Length if present
    idx = headers.find(b"content-length:")
    if idx != -1:
        try:
            clen = int(headers[idx + 15:].split(b"\r\n", 1)[0].strip())
            body = body[:clen]
        except (ValueError, IndexError):
            pass
    return body


def _identify(body: bytes):
    for magic, ftype, is_exe in _MAGIC:
        if body.startswith(magic):
            return ftype, is_exe
    return None, False


def _file_hashes(body: bytes) -> dict:
    """The three digests a threat-intel lookup asks for. MD5 and SHA-1 are weak
    for security but are exactly what MalwareBazaar, VirusTotal and most IOC feeds
    key on, so a carved file needs all three to be searchable — this is
    fingerprinting, not a security primitive."""
    return {
        "md5":    hashlib.md5(body, usedforsecurity=False).hexdigest(),
        "sha1":   hashlib.sha1(body, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(body).hexdigest(),
    }


def _notable_strings(body: bytes) -> list[str]:
    """URLs and CTF flags embedded in a carved file — the strings an analyst would
    grep for. Reuses the artifact hunter's flag extractor so the set stays in sync."""
    from packetiq.detection.artifact_hunter import find_flags

    head = body[:_META_SCAN]
    out: list[str] = []
    for m in _URL_IN_FILE.finditer(head):
        url = m.group(0).decode("utf-8", "replace").rstrip(".,);'\"")
        if url not in out:
            out.append(url)
    for f in find_flags(head):
        if f["value"] not in out:
            out.append(f["value"])
    return out[:10]


def _file_metadata(body: bytes, ftype: str) -> dict:
    """Document / image metadata: a PDF's Title and Author, a PNG tEXt chunk, a
    JPEG comment. These carry provenance (who authored a dropped document) and are
    a classic place to hide a flag."""
    head = body[:_META_SCAN]
    meta: dict = {}
    if ftype == "PDF":
        title = _PDF_TITLE.search(head)
        author = _PDF_AUTHOR.search(head)
        if title:
            meta["title"] = title.group(1).decode("latin-1", "replace").strip()
        if author:
            meta["author"] = author.group(1).decode("latin-1", "replace").strip()
    elif ftype == "PNG image":
        text = _PNG_TEXT.search(head)
        if text:
            key = text.group(1).decode("latin-1", "replace").strip()
            val = text.group(2).decode("latin-1", "replace").strip()
            meta["text"] = f"{key}: {val}" if val else key
    elif ftype == "JPEG image":
        idx = head.find(b"\xff\xfe")
        if idx != -1 and idx + 4 <= len(head):
            length = int.from_bytes(head[idx + 2:idx + 4], "big")
            comment = head[idx + 4: idx + 2 + length].decode("latin-1", "replace").strip()
            if comment:
                meta["comment"] = comment
    return meta


def _file_artifacts(body: bytes, ftype: str) -> dict:
    """The optional enrichment for a carved-file finding: embedded strings and
    document/image metadata, each added only when present."""
    out: dict = {}
    strings = _notable_strings(body)
    if strings:
        out["strings"] = strings
    metadata = _file_metadata(body, ftype)
    if metadata:
        out["metadata"] = metadata
    return out


def _event(sev, src_ip, dst_ip, dport, desc, evidence, ts) -> DetectionEvent:
    return DetectionEvent(
        event_type   = EventType.MALICIOUS_FILE,
        severity     = sev,
        src_ip       = src_ip,
        dst_ip       = dst_ip,
        dst_port     = dport,
        protocol     = "HTTP",
        timestamp    = ts,
        packet_count = 1,
        confidence   = 0.95 if sev == Severity.CRITICAL else 0.6,
        description  = desc,
        evidence     = evidence,
    )
