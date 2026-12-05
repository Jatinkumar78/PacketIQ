"""
Domain-resolution synthesis — which domain each external IP is, so the copilot can
answer "what is the domain from 153.92.1.49" (the Lumma Stealer C2) as fact.

Why this module exists
----------------------
The question "the domain from <C2 IP>" is answered on the wire three ways at once:
the DNS A/AAAA answer that resolved the name, the TLS SNI the client requested, and
the HTTP Host header. The extractor now folds all three into a passive-DNS map
(`result.dns_resolutions` = {ip: [domains]}), but a real capture resolves a hundred-
plus external IPs — almost all benign CDN, cloud and OS-telemetry. Dumping them all
would bury the one that matters, so a small local model answered "the domain is not
in the provided evidence".

This module renders only the resolutions worth a reader's attention — an IP a
detector flagged, or one whose domain uses a high-abuse TLD — and pre-computes the
"ANSWER — domain for <ip>: <domain>" line for each, with a one-line count of the
benign remainder. The benign ones are not lost: the web and CLI panels show the
whole map.

Pure and deterministic: dicts in, text / JSON out, no I/O and no scapy, so the CLI
copilot context (`context_builder`) and the web copilot context
(`webapp.app._build_chat_context`) both call the one function and answer identically.
"""

from __future__ import annotations

import ipaddress

# High-abuse top-level domains — the ones malware families (Lumma, stealers,
# loaders) register on far out of proportion to their legitimate use. A domain
# under one of these is surfaced even when no detector flagged its IP, so the C2
# and its follow-up domains are not lost among benign CDN resolutions.
_SUSPICIOUS_TLDS = frozenset({
    "su", "cc", "cyou", "sbs", "lat", "top", "xyz", "icu", "click", "shop",
    "online", "gq", "tk", "ml", "ga", "cf", "work", "rest", "zip", "mov",
    "monster", "quest", "cfd", "lol", "makeup", "bond",
})


def _is_external(ip: str) -> bool:
    """A routable, non-local IP — the only kind a domain-resolution answer is about."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_multicast
                or addr.is_link_local or addr.is_reserved or addr.is_unspecified)


def _ip_sort_key(ip: str):
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


def _suspicious_domain(domain: str) -> bool:
    tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
    return tld in _SUSPICIOUS_TLDS


def build_resolutions(dns_resolutions: dict | None, flagged_ips=None) -> list[dict]:
    """One record per EXTERNAL IP in the resolution map: ``{ip, domains, notable}``.
    ``notable`` is True when the IP was flagged by a detector or resolves from a
    high-abuse-TLD domain. Sorted notable-first, then by IP."""
    flagged = {str(i) for i in (flagged_ips or [])}
    records: list[dict] = []
    for ip, domains in (dns_resolutions or {}).items():
        if not _is_external(ip):
            continue
        doms = [d for d in domains if d]
        if not doms:
            continue
        notable = ip in flagged or any(_suspicious_domain(d) for d in doms)
        records.append({"ip": ip, "domains": doms, "notable": notable})
    records.sort(key=lambda r: (not r["notable"], _ip_sort_key(r["ip"])))
    return records


def resolutions_section(dns_resolutions: dict | None, flagged_ips=None) -> str:
    """Render the DOMAIN RESOLUTIONS section for the copilot context, or "" when no
    external IP resolved to a domain."""
    records = build_resolutions(dns_resolutions, flagged_ips)
    if not records:
        return ""
    notable = [r for r in records if r["notable"]]
    benign = [r for r in records if not r["notable"]]

    lines = ["=== DOMAIN RESOLUTIONS (which domain each external IP is) ==="]
    lines.append("  Each IP below is paired with the domain it resolved from (DNS A/AAAA answer), "
                 "was requested as (TLS SNI) or was served (HTTP Host). To answer \"what domain is "
                 "<IP>\" or \"the domain from <IP>\", read the matching line here — it is read off "
                 "the capture, so state it as fact.")
    if notable:
        lines.append("  SUSPICIOUS destinations (flagged by a detector, or a high-abuse TLD):")
        for r in notable:
            doms = ", ".join(r["domains"])
            lines.append(f"    {r['ip']}  ←  {doms}")
            lines.append(f"        ANSWER — domain for {r['ip']}: {doms}")
    if benign:
        lines.append(f"  Plus {len(benign)} other external IPs resolved to common CDN / cloud / "
                     "OS-telemetry domains (Google, Microsoft, Akamai, Cloudflare, …), not shown "
                     "here; the full map is in the Resolutions panel.")
    return "\n".join(lines)


def resolutions_payload(dns_resolutions: dict | None, flagged_ips=None) -> dict:
    """JSON-ready view for the web Resolutions panel: every external IP↔domain
    record (notable first), built from the one ``build_resolutions`` so the panel,
    the CLI and the copilot never disagree."""
    records = build_resolutions(dns_resolutions, flagged_ips)
    return {"resolutions": records} if records else {}
