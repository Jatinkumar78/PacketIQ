"""
DNS Anomaly Detector.

Detects:
  1. DGA-like domains      — high Shannon entropy + unusual length patterns
  2. DNS tunneling          — excessively long query names (data exfil via DNS)
  3. High-volume single name — one FQDN re-queried a lot (LOW/informational only)
  4. Non-standard resolvers — DNS to unexpected IPs (not common public resolvers)
  5. Rare TLD usage         — queries to suspicious/uncommon TLDs

Uses: ExtractionResult.dns_queries
"""

import math
from collections import Counter, defaultdict

from packetiq.detection.models import DetectionEvent, EventType, Severity
from packetiq.extractor.data_extractor import ExtractionResult

# ── Thresholds ────────────────────────────────────────────────────────────────
DGA_ENTROPY_THRESHOLD   = 3.8   # Raised from 3.5 — reduces legitimate domain false positives
DGA_MIN_LENGTH          = 12    # Raised from 10 — short labels are rarely DGA
TUNNEL_LABEL_LENGTH     = 50    # query name characters → tunneling suspicion
EXCESSIVE_QUERY_COUNT   = 20    # same domain queried more than N times
RATE_WINDOW_SECS        = 60.0
RATE_THRESHOLD          = 15    # queries to same domain in RATE_WINDOW_SECS
# DNS exfiltration reconstruction: how many data-bearing subdomain queries to one
# base domain before we bother concatenating and decoding them, and the minimum
# reconstructed length worth hunting.
EXFIL_MIN_QUERIES       = 3
EXFIL_MIN_BYTES         = 16

# Well-known public resolvers — DNS to these is normal
KNOWN_RESOLVERS = {
    "8.8.8.8", "8.8.4.4",           # Google
    "1.1.1.1", "1.0.0.1",           # Cloudflare
    "9.9.9.9", "149.112.112.112",    # Quad9
    "208.67.222.222", "208.67.220.220",  # OpenDNS
    "4.2.2.1", "4.2.2.2",           # Level3
    "64.6.64.6", "64.6.65.6",       # Verisign
    "185.228.168.9", "185.228.169.9", # CleanBrowsing
}

# mDNS multicast addresses — always legitimate, never flag
MDNS_MULTICAST = {
    "224.0.0.251",   # IPv4 mDNS (Bonjour/Avahi)
    "ff02::fb",      # IPv6 mDNS
    "ff02::1:3",     # IPv6 LLMNR
    "224.0.0.252",   # IPv4 LLMNR
}

# TLDs that are frequently abused for C2 / fast-flux / phishing
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".online", ".site", ".info", ".biz",
    ".tk",  ".ml",  ".ga",  ".cf",  ".gq",   # Freenom gTLDs
    ".ru",  ".pw",  ".cc",  ".su",
}

# ── Trusted domain suffixes ───────────────────────────────────────────────────
# Domains whose registered name (sld.tld) is known-good — never flag for DGA.
# Match against the full FQDN with `fqdn.endswith(suffix)` or `fqdn == suffix`.
TRUSTED_DOMAIN_SUFFIXES: set[str] = {
    # CDNs
    "cloudflare.com", "cloudflare.net", "cloudflare-relay.net",
    "cloudfront.net", "akamai.net", "akamaiedge.net", "akamaihd.net",
    "akamaitechnologies.com", "edgesuite.net", "edgekey.net",
    "fastly.net", "fastly.com", "fastlylb.net",
    "llnwd.net", "llnwi.net",          # Limelight
    "cdn.ampproject.org",
    "googleusercontent.com",
    # Google
    "google.com", "google-analytics.com", "googletagmanager.com",
    "googleapis.com", "gstatic.com", "googlesyndication.com",
    "doubleclick.net", "googleadservices.com", "google.co.uk",
    "gmail.com", "youtube.com", "ytimg.com",
    # Microsoft
    "microsoft.com", "microsoftonline.com", "azure.com", "azureedge.net",
    "windows.net", "live.com", "msn.com", "office.com", "office365.com",
    "bing.com", "linkedin.com", "skype.com", "sharepoint.com",
    # Amazon / AWS
    "amazonaws.com", "amazon.com", "awsstatic.com",
    # Apple
    "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
    # Meta / Social
    "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com",
    "twitter.com", "twimg.com", "t.co",
    # Advertising / Analytics (legitimate)
    "adnxs.com", "criteo.com", "outbrain.com", "taboola.com",
    "hotjar.com", "mixpanel.com", "segment.com", "segment.io",
    # Telemetry / Update services
    "digicert.com", "letsencrypt.org", "ocsp.verisign.net",
    "usertrust.com", "comodoca.com",
    # Common SaaS
    "salesforce.com", "hubspot.com", "zendesk.com", "intercom.io",
    "cloudinary.com", "stripe.com", "twilio.com", "sendgrid.net",
    # Akamai / CDN aliases
    "akam.net",
}


def _is_trusted_domain(fqdn: str) -> bool:
    """Return True if the FQDN ends with a known-good registered domain."""
    fqdn = fqdn.rstrip(".").lower()
    for suffix in TRUSTED_DOMAIN_SUFFIXES:
        if fqdn == suffix or fqdn.endswith("." + suffix):
            return True
    return False


def _is_local_name_resolution(qname: str, dst: str) -> bool:
    """True for mDNS / LLMNR link-local name resolution, which is never tunneling.

    mDNS (224.0.0.251 / ff02::fb) and LLMNR (224.0.0.252 / ff02::1:3) are
    link-local *multicast* service discovery — Bonjour/Avahi, Chromecast,
    AirPrint printers, Spotify Connect. The traffic stays on the segment and
    reaches no authoritative server, so it cannot carry an exfiltration tunnel.
    Yet its instance names ("Jatin's MacBook Pro._device-info._tcp.local") and
    the reserved ``.local`` pseudo-TLD (RFC 6762) routinely run past the
    tunneling length threshold, so without this guard ordinary device discovery
    reads as a HIGH "DNS tunneling" finding.

    Recognised two ways, so a mis-stored destination still can't slip through:
    a multicast destination (IPv4 224.0.0.0/4, or IPv6 ff00::/8 — matched even
    with a trailing ``:port``), or a ``.local`` query name.
    """
    host = (dst or "").strip().strip("[]").lower()
    octet = host.split(".", 1)[0]
    if host.startswith("ff") or (octet.isdigit() and 224 <= int(octet) <= 239):
        return True
    return (qname or "").rstrip(".").lower().endswith(".local")


def detect(result: ExtractionResult) -> list[DetectionEvent]:
    events: list[DetectionEvent] = []
    events.extend(_dga_detection(result))
    events.extend(_tunneling_detection(result))
    events.extend(_reconstruct_exfil(result))
    events.extend(_excessive_queries(result))
    events.extend(_non_standard_resolver(result))
    events.extend(_suspicious_tld(result))
    return events


# ── DNS Exfiltration Reconstruction ───────────────────────────────────────────

def _base_domain(fqdn: str) -> str:
    """The registrable base (last two labels): 'attacker.com' from 'a.b.attacker.com'."""
    parts = fqdn.rstrip(".").lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else "")


def _subdomain_data(fqdn: str, base: str) -> str:
    """Everything to the left of the base domain — the part that carries the data."""
    name = fqdn.rstrip(".").lower()
    suffix = "." + base
    return name[: -len(suffix)] if name.endswith(suffix) else ""


def _reconstruct_exfil(result: ExtractionResult) -> list[DetectionEvent]:
    """Rebuild data smuggled out through DNS subdomain labels, then decode it.

    Tools like dnscat2 and iodine, and almost every CTF DNS challenge, encode a
    payload into the subdomain of each query: `<chunk>.<chunk>.tunnel.evil.com`.
    Grouping every query by its base domain, ordering by time, concatenating the
    left-hand labels and running the result through the artifact decoder turns a
    page of long DNS names into the file, flag or command that actually left. The
    decoded value is emitted as evidence so the copilot can state it.
    """
    from packetiq import config
    from packetiq.detection import artifact_hunter

    min_queries = config.get("dns", "exfil_min_queries", EXFIL_MIN_QUERIES)
    events: list[DetectionEvent] = []
    by_base: dict[str, list[dict]] = defaultdict(list)
    for q in result.dns_queries:
        qname = q.get("qname") or ""
        if not qname or _is_trusted_domain(qname):
            continue
        base = _base_domain(qname)
        if base and _subdomain_data(qname, base):
            by_base[base].append(q)

    for base, entries in by_base.items():
        if len(entries) < min_queries:
            continue
        ordered = sorted(entries, key=lambda e: e.get("ts", 0.0))
        label_lists = [(e.get("qname") or "").rstrip(".").lower().split(".") for e in ordered]
        # Strip the constant structural labels (the base domain and any fixed
        # subdomain like `tunnel.`); what varies is the data. Stripping only the
        # base would splice a fixed `tunnel` into the middle of the payload and
        # break the decode.
        keep_from = _common_suffix_count(label_lists)
        chunks: list[str] = []
        for labels in label_lists:
            data = "".join(labels[:-keep_from])
            # A retry re-sends the same chunk; keep the data as sent once.
            if data and (not chunks or chunks[-1] != data):
                chunks.append(data)
        reconstructed = "".join(chunks)
        if len(reconstructed) < EXFIL_MIN_BYTES:
            continue

        hunt = artifact_hunter.inspect_blob(reconstructed.encode("utf-8", "replace"))
        if not (hunt["flags"] or hunt["secrets"] or hunt["decoded"]):
            continue

        flags = [f["value"] for f in hunt["flags"]]
        secrets = [f"{s['detail']}: {s['value']}" for s in hunt["secrets"]]
        decoded = [f"[{d['chain']}] {d['preview']}" for d in hunt["decoded"]]
        highlight = (flags[0] if flags else (secrets[0] if secrets else decoded[0]))
        src = _dominant_src(entries)

        evidence: dict = {
            "base_domain": base,
            "queries": len(entries),
            "reconstructed_bytes": len(reconstructed),
            "reconstructed": reconstructed[:200] + ("…" if len(reconstructed) > 200 else ""),
            "mitre": "T1048.003 / T1071.004",
            "note": "The payload was carried in the subdomain labels of DNS queries "
                    "and reassembled in time order. The decoded value above is what "
                    "left the network; a flag or secret here is the literal value.",
        }
        if flags:
            evidence["flags"] = flags
        if secrets:
            evidence["secrets"] = secrets
        if decoded:
            evidence["decoded"] = decoded

        events.append(DetectionEvent(
            event_type   = EventType.DNS_TUNNELING,
            severity     = Severity.CRITICAL,
            src_ip       = src,
            dst_ip       = None,
            dst_port     = 53,
            protocol     = "DNS",
            description  = (
                f"DNS exfiltration reconstructed from {len(entries)} subdomain "
                f"queries to {base} → {highlight}"
            ),
            timestamp    = min((e.get("ts", 0.0) for e in entries), default=0.0),
            packet_count = len(entries),
            confidence   = 0.95,
            evidence     = evidence,
        ))

    return events


def _common_suffix_count(label_lists: list[list[str]]) -> int:
    """How many trailing labels are identical across every query (≥2, the base).

    Extends past the base domain for as long as the next label from the right is
    the same in every query and every query still keeps at least one data label,
    so a fixed `tunnel.` subdomain is treated as structure, not payload.
    """
    k = 2
    while all(len(labels) > k for labels in label_lists):
        if len({labels[-(k + 1)] for labels in label_lists}) != 1:
            break
        k += 1
    return k


def _dominant_src(entries: list[dict]) -> str:
    srcs = Counter(e.get("src", "") for e in entries if e.get("src"))
    return srcs.most_common(1)[0][0] if srcs else ""


# ── DGA Detection ─────────────────────────────────────────────────────────────

def _dga_detection(result: ExtractionResult) -> list[DetectionEvent]:
    """
    Flag domains where the second-level domain label has high Shannon entropy
    (characteristic of algorithmically generated names) and sufficient length.
    Trusted CDN/analytics/cloud domains are explicitly excluded.
    """
    from packetiq import config
    entropy_threshold = config.get("dns", "dga_entropy_threshold", DGA_ENTROPY_THRESHOLD)
    min_length = config.get("dns", "dga_min_length", DGA_MIN_LENGTH)
    events: list[DetectionEvent] = []
    flagged: set[str] = set()

    for q in result.dns_queries:
        qname = q.get("qname", "") or ""
        if not qname:
            continue

        # Skip known-good domains before any entropy calculation
        if _is_trusted_domain(qname):
            continue

        sld = _extract_sld(qname)
        if not sld or sld in flagged:
            continue
        if len(sld) < min_length:
            continue

        entropy = _shannon_entropy(sld)
        if entropy < entropy_threshold:
            continue

        # Additional sanity check: real DGA domains rarely contain hyphens in
        # structured patterns (like "google-analytics"). Skip if it looks like
        # a compound word (has 1-2 hyphens with reasonable sub-word lengths).
        if _looks_like_compound_word(sld):
            continue

        flagged.add(sld)
        events.append(DetectionEvent(
            event_type   = EventType.DNS_ANOMALY,
            severity     = Severity.HIGH,
            src_ip       = q.get("src", ""),
            dst_ip       = q.get("dst"),
            dst_port     = 53,
            protocol     = "DNS",
            description  = f"Potential DGA domain queried: {qname}",
            timestamp    = q.get("ts", 0.0),
            packet_count = 1,
            # Scored against the threshold that actually made this a finding,
            # not the module default. Lowering `dga_entropy_threshold` in
            # packetiq.toml used to yield a NEGATIVE confidence (entropy 3.585
            # against a hardcoded 3.8 gave -0.215, rendered as "-22%"), and the
            # evidence then contradicted the configured value. Clamped at 0 so
            # no future threshold change can push it below zero again.
            confidence   = min(1.0, max(0.0, entropy - entropy_threshold)),
            evidence     = {
                "domain":           qname,
                "sld":              sld,
                "entropy":          round(entropy, 3),
                "entropy_threshold": entropy_threshold,
                "sld_length":       len(sld),
            },
        ))

    return events


def _looks_like_compound_word(sld: str) -> bool:
    """
    Heuristic: legitimate compound names like 'google-analytics' or
    'amazon-cloudfront' have 1-3 hyphens where each segment is ≥ 3 chars.
    Real DGA output rarely has this structured hyphen pattern.
    """
    if "-" not in sld:
        return False
    parts = sld.split("-")
    # All parts have at least 3 chars → likely a human-readable compound name
    if all(len(p) >= 3 for p in parts) and len(parts) <= 4:
        return True
    return False


# ── DNS Tunneling ──────────────────────────────────────────────────────────────

def _tunneling_detection(result: ExtractionResult) -> list[DetectionEvent]:
    """
    DNS tunneling tools (dnscat2, iodine) encode data in query names,
    producing unusually long subdomain labels. Flag queries where the
    full FQDN exceeds TUNNEL_LABEL_LENGTH characters.

    mDNS/LLMNR link-local service discovery is excluded: its instance names run
    long but it is multicast traffic that never reaches an authoritative server,
    so it cannot be a tunnel (see `_is_local_name_resolution`).
    """
    events: list[DetectionEvent] = []
    seen_sources: set[str] = set()

    # Oversized, non-trusted query counts per source, built in a single pass.
    # This used to be a comprehension over every DNS query, re-run inside the
    # loop below for each distinct source — O(sources x queries). A capture with
    # many spoofed sources made that quadratic, and analysing a hostile capture
    # is the job, so the cost had to come off the input size.
    long_by_src: Counter = Counter()
    for x in result.dns_queries:
        xname = x.get("qname", "") or ""
        if (len(xname) >= TUNNEL_LABEL_LENGTH
                and not _is_trusted_domain(xname)
                and not _is_local_name_resolution(xname, x.get("dst", "") or "")):
            long_by_src[x.get("src", "")] += 1

    for q in result.dns_queries:
        qname = q.get("qname", "") or ""
        if len(qname) < TUNNEL_LABEL_LENGTH:
            continue

        # Trusted CDNs with long names (CDN tokens, signed URLs) → skip
        if _is_trusted_domain(qname):
            continue

        # mDNS/LLMNR (Bonjour, Chromecast, AirPrint) uses long `.local` names to
        # a multicast group — link-local discovery, not an exfiltration tunnel.
        if _is_local_name_resolution(qname, q.get("dst", "") or ""):
            continue

        src = q.get("src", "")
        if src in seen_sources:
            continue
        seen_sources.add(src)

        long_count = long_by_src[src]

        severity = Severity.CRITICAL if long_count >= 5 else Severity.HIGH
        events.append(DetectionEvent(
            event_type   = EventType.DNS_TUNNELING,
            severity     = severity,
            src_ip       = src,
            dst_ip       = q.get("dst"),
            dst_port     = 53,
            protocol     = "DNS",
            description  = (
                f"DNS tunneling suspected — {long_count} oversized "
                f"query names from {src} (longest: {len(qname)} chars)"
            ),
            timestamp    = q.get("ts", 0.0),
            packet_count = long_count,
            confidence   = min(1.0, long_count / 10),
            evidence     = {
                "long_query_count":  long_count,
                "length_threshold":  TUNNEL_LABEL_LENGTH,
                "sample_query":      qname[:80] + ("…" if len(qname) > 80 else ""),
                "sample_length":     len(qname),
            },
        ))

    return events


# ── Excessive Query Rate ───────────────────────────────────────────────────────

def _excessive_queries(result: ExtractionResult) -> list[DetectionEvent]:
    """
    Surface domains queried an unusually high number of times as **LOW /
    informational** context — NOT a threat classification.

    Repeatedly re-resolving the *same* FQDN is a TTL / caching / client-polling
    artifact (e.g. a Dropbox or Firefox-tiles client polling one host hundreds of
    times), not an attack: it was the dominant precision cost on real benign
    traffic. The genuinely malicious DNS patterns are handled by dedicated,
    discriminative detectors — many *distinct* high-entropy subdomains (DGA →
    `_dga_detection`), oversized query names (tunneling → `_tunneling_detection`),
    and known-bad names (IOC match). So volume-of-one-name is emitted only as LOW
    context, below the MEDIUM alerting threshold, and never drives a verdict.
    """
    events: list[DetectionEvent] = []

    # One pass to group queries by name. The two comprehensions this replaces
    # each walked every DNS query again for every qualifying domain, so a
    # capture carrying many high-volume names cost O(domains x queries):
    # measured at 0.09s for 6k queries but 8.6s for 96k, i.e. ~37 minutes for
    # the 1.5M queries a ~120MB capture holds. Severity here is only LOW, so
    # the analysis hung on context that never drives a verdict.
    by_domain: dict[str, list] = defaultdict(list)
    for q in result.dns_queries:
        name = q.get("qname", "")
        if name:
            by_domain[name].append(q)

    for domain, entries in by_domain.items():
        count = len(entries)
        if count < EXCESSIVE_QUERY_COUNT:
            continue

        # Don't flag high-volume queries to known CDN/analytics domains —
        # browsers legitimately hammer these hundreds of times per session.
        if _is_trusted_domain(domain):
            continue

        srcs = list({q["src"] for q in entries})
        ts_list = sorted(q["ts"] for q in entries)
        max_rate = _max_window_count(ts_list, RATE_WINDOW_SECS)

        # Informational only — repetition of a single name is not discriminative.
        severity = Severity.LOW
        events.append(DetectionEvent(
            event_type   = EventType.DNS_ANOMALY,
            severity     = severity,
            src_ip       = srcs[0] if len(srcs) == 1 else f"{len(srcs)} sources",
            dst_port     = 53,
            protocol     = "DNS",
            description  = (
                f"High-volume DNS to a single name (informational) — {domain!r} "
                f"queried {count}× (max {max_rate} in {int(RATE_WINDOW_SECS)}s)"
            ),
            packet_count = count,
            confidence   = min(1.0, count / 100),
            evidence     = {
                "domain":           domain,
                "total_queries":    count,
                "max_in_window":    max_rate,
                "window_secs":      RATE_WINDOW_SECS,
                "source_ips":       srcs[:5],
                "pattern":          "beaconing" if max_rate >= RATE_THRESHOLD else "high_volume",
            },
        ))

    return events


# ── Non-standard Resolver ──────────────────────────────────────────────────────

def _non_standard_resolver(result: ExtractionResult) -> list[DetectionEvent]:
    """
    DNS queries going to IPs that are NOT known public resolvers or
    the local RFC1918 range may indicate DNS hijacking or rogue resolver use.
    mDNS/LLMNR multicast addresses are excluded — they are always legitimate.
    """
    events: list[DetectionEvent] = []
    from packetiq.utils.helpers import is_private_ip, same_org_network
    flagged: set[tuple] = set()

    for q in result.dns_queries:
        dst = q.get("dst", "") or ""
        if not dst:
            continue
        if dst in KNOWN_RESOLVERS:
            continue
        # mDNS and LLMNR multicast — completely normal link-local protocol
        if dst in MDNS_MULTICAST:
            continue
        # Strip port if present (e.g. "224.0.0.251:53" → "224.0.0.251")
        dst_host = dst.split(":")[0] if ":" in dst and not dst.startswith("[") else dst
        dst_host = dst_host.strip("[]")
        if dst_host in MDNS_MULTICAST:
            continue
        # Any multicast address is link-local protocol traffic, never a resolver.
        # A leading "ff" is the whole of IPv6 ff00::/8; the previous "ff0"/"ff2"
        # pair missed the transient and source-specific groups (ff1e::, ff3e::)
        # and "ff2" is not a flag combination RFC 4291 allows in the first place.
        if dst_host.lower().startswith(("224.", "239.", "ff")):
            continue
        if is_private_ip(dst_host):
            continue
        # An organisation's own resolver on a public IP (same /16 as the client —
        # e.g. a campus DNS server) is not a rogue/hijacked resolver. A genuine
        # off-network resolver (different /16) is still flagged.
        if same_org_network(q.get("src", ""), dst_host):
            continue

        key = (q.get("src", ""), dst)
        if key in flagged:
            continue
        flagged.add(key)

        events.append(DetectionEvent(
            event_type   = EventType.DNS_ANOMALY,
            severity     = Severity.MEDIUM,
            src_ip       = q.get("src", ""),
            dst_ip       = dst,
            dst_port     = 53,
            protocol     = "DNS",
            description  = f"DNS query to non-standard public resolver: {dst}",
            timestamp    = q.get("ts", 0.0),
            packet_count = 1,
            confidence   = 0.6,
            evidence     = {
                "resolver_ip": dst,
                "known_resolvers": list(KNOWN_RESOLVERS),
            },
        ))

    return events


# ── Suspicious TLD ─────────────────────────────────────────────────────────────

def _suspicious_tld(result: ExtractionResult) -> list[DetectionEvent]:
    """Flag queries to known-abused TLDs."""
    events: list[DetectionEvent] = []
    tld_groups: dict[str, list[dict]] = defaultdict(list)

    for q in result.dns_queries:
        qname = (q.get("qname") or "").lower()
        if _is_trusted_domain(qname):
            continue
        for tld in SUSPICIOUS_TLDS:
            if qname.endswith(tld):
                tld_groups[tld].append(q)
                break

    for tld, queries in tld_groups.items():
        srcs = list({q["src"] for q in queries if q.get("src")})
        domains = list({q["qname"] for q in queries if q.get("qname")})
        events.append(DetectionEvent(
            event_type   = EventType.DNS_ANOMALY,
            severity     = Severity.LOW,
            src_ip       = srcs[0] if len(srcs) == 1 else f"{len(srcs)} sources",
            dst_port     = 53,
            protocol     = "DNS",
            description  = (
                f"Queries to suspicious TLD {tld!r} — "
                f"{len(queries)} queries, {len(domains)} unique domains"
            ),
            packet_count = len(queries),
            confidence   = 0.5,
            evidence     = {
                "tld":             tld,
                "query_count":     len(queries),
                "unique_domains":  len(domains),
                "sample_domains":  domains[:5],
                "source_ips":      srcs[:5],
            },
        ))

    return events


# ── Helpers ───────────────────────────────────────────────────────────────────

def _shannon_entropy(text: str) -> float:
    """Shannon entropy of a string (bits per character)."""
    if not text:
        return 0.0
    freq = Counter(text.lower())
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _extract_sld(fqdn: str) -> str:
    """Extract second-level domain label from FQDN (e.g. 'google' from 'www.google.com')."""
    parts = fqdn.rstrip(".").lower().split(".")
    if len(parts) >= 2:
        return parts[-2]
    return parts[0] if parts else ""


def _max_window_count(sorted_ts: list[float], window: float) -> int:
    """Sliding window maximum — O(n) two-pointer."""
    if not sorted_ts:
        return 0
    left = 0
    best = 0
    for right in range(len(sorted_ts)):
        while sorted_ts[right] - sorted_ts[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best
