"""The threat-intel aggregator.

It pulls the indicators the capture already produced — carved-file SHA-256s first,
then external IPs, then resolved domains — and asks each configured provider about
each one, through the cache and a per-provider rate limiter. A provider that needs a
key it does not have is skipped (and reported as such), never guessed around. The
result is an honest per-indicator consensus: flagged iff some provider flagged it,
with every source's verdict kept for display.

Nothing here runs by default: analysis calls the aggregator only when the user opts
in (``--threat-intel`` / the web "Threat intel" action), because a lookup sends an
indicator to a third-party service.
"""

from __future__ import annotations

import time
from dataclasses import asdict

from packetiq.threatintel import keyvault
from packetiq.threatintel.cache import IntelCache
from packetiq.threatintel.http import HttpClient
from packetiq.threatintel.models import (
    DOMAIN,
    ERROR,
    HASH,
    IP,
    AggregatedIndicator,
    Indicator,
    ProviderVerdict,
    ThreatIntelResult,
)
from packetiq.threatintel.providers.local import LocalFeedProvider
from packetiq.threatintel.providers.otx import OTXProvider
from packetiq.threatintel.providers.virustotal import VirusTotalProvider
from packetiq.threatintel.ratelimit import RateLimiter

_MAX_PER_KIND = 25   # cap each indicator kind — free-tier quotas are small


def default_providers() -> list:
    """The providers queried unless a caller supplies its own list."""
    return [LocalFeedProvider(), VirusTotalProvider(), OTXProvider()]


def _dedup(values) -> list:
    out: list = []
    seen: set = set()
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _field(result, name, default):
    """Read a field whether ``result`` is an ``ExtractionResult`` (CLI) or the
    serialized result dict (web) — the two surfaces share this one extractor."""
    if isinstance(result, dict):
        return result.get(name, default)
    return getattr(result, name, default)


def extract_indicators(result) -> list:
    """The capture's own IOCs, hash-first, deduped and capped per kind."""
    files = (_field(result, "file_transfers", {}) or {}).get("files", []) or []
    hashes = _dedup((f.get("sha256") or "").lower() for f in files)[:_MAX_PER_KIND]
    ips = _dedup(sorted(_field(result, "external_ips", set()) or set()))[:_MAX_PER_KIND]
    domains = _dedup(
        domain.lower()
        for domains_for_ip in (_field(result, "dns_resolutions", {}) or {}).values()
        for domain in domains_for_ip
    )[:_MAX_PER_KIND]
    return (
        [Indicator(h, HASH) for h in hashes]
        + [Indicator(i, IP) for i in ips]
        + [Indicator(d, DOMAIN) for d in domains]
    )


def _safe_lookup(provider, indicator, http, api_key) -> ProviderVerdict:
    """A provider must never crash the analysis — any exception becomes an ERROR
    verdict so the rest of the aggregation still runs."""
    try:
        return provider.lookup(indicator, http, api_key)
    except Exception as exc:   # noqa: BLE001 - defensive: isolate a misbehaving provider
        return ProviderVerdict(
            provider.name, indicator.value, indicator.kind, ERROR,
            detail=f"lookup failed: {exc.__class__.__name__}")


def aggregate(result, *, providers=None, http=None, cache=None,
              sleep=time.sleep, now=time.monotonic) -> ThreatIntelResult:
    """Query every configured provider about the capture's indicators."""
    providers = default_providers() if providers is None else providers
    http = HttpClient() if http is None else http
    cache = IntelCache() if cache is None else cache
    indicators = extract_indicators(result)

    active: list = []
    skipped: dict = {}
    for provider in providers:
        api_key = None
        if provider.requires_key:
            api_key = keyvault.get_key(provider.name)
            if api_key is None:
                skipped[provider.name] = "no API key configured"
                continue
        active.append((provider, api_key))

    limiters = {p.name: RateLimiter(p.per_minute, now=now, sleep=sleep)
                for p, _ in active}

    stats = {"indicators": len(indicators), "queried": 0,
             "cache_hits": 0, "flagged": 0}
    aggregated: list = []
    for indicator in indicators:
        verdicts: list = []
        for provider, api_key in active:
            if indicator.kind not in provider.supports:
                continue
            cached = cache.get(provider.name, indicator.kind, indicator.value)
            if cached is not None:
                verdicts.append(ProviderVerdict(**cached))
                stats["cache_hits"] += 1
                continue
            limiters[provider.name].acquire()
            verdict = _safe_lookup(provider, indicator, http, api_key)
            cache.put(provider.name, indicator.kind, indicator.value, asdict(verdict))
            stats["queried"] += 1
            verdicts.append(verdict)
        flagged = sum(1 for v in verdicts if v.malicious)
        if flagged:
            stats["flagged"] += 1
        aggregated.append(AggregatedIndicator(
            indicator.value, indicator.kind, flagged > 0, flagged, verdicts))

    return ThreatIntelResult(
        indicators=aggregated,
        providers_used=[p.name for p, _ in active],
        providers_skipped=skipped,
        stats=stats)


def to_payload(ti: ThreatIntelResult) -> dict:
    """A JSON-ready view of the aggregation — the single shape the CLI panel, the
    web view and the copilot context all read, so they never disagree."""
    return {
        "indicators": [
            {
                "indicator": a.indicator,
                "kind": a.kind,
                "malicious": a.malicious,
                "flagged_by": a.flagged_by,
                "sources": [asdict(v) for v in a.sources],
            }
            for a in ti.indicators
        ],
        "providers_used": list(ti.providers_used),
        "providers_skipped": dict(ti.providers_skipped),
        "stats": dict(ti.stats),
    }
