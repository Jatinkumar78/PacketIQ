"""AlienVault OTX provider (API v1).

Endpoints (``X-OTX-API-KEY`` header):
  hash   -> GET /api/v1/indicators/file/{hash}/general
  ip     -> GET /api/v1/indicators/IPv4/{ip}/general
  domain -> GET /api/v1/indicators/domain/{domain}/general
The verdict reads ``pulse_info.count`` — the number of community threat "pulses" the
indicator appears in — and names the first few pulses.

Implemented to OTX's documented v1 contract and covered against fixture responses; a
live API key is needed to confirm end-to-end (no live call is made in tests or during
development).
"""

from __future__ import annotations

from packetiq.threatintel.http import HttpClient
from packetiq.threatintel.models import (
    CLEAN,
    DOMAIN,
    ERROR,
    HASH,
    IP,
    NO_KEY,
    NOT_FOUND,
    OK,
    RATE_LIMITED,
    Indicator,
    ProviderVerdict,
)
from packetiq.threatintel.providers.base import Provider

_SECTION = {HASH: "file", IP: "IPv4", DOMAIN: "domain"}


class OTXProvider(Provider):
    name = "otx"
    label = "AlienVault OTX"
    supports = frozenset({HASH, IP, DOMAIN})
    requires_key = True
    per_minute = 0      # no strict public per-minute cap documented
    note = "AlienVault OTX — community threat-sharing pulses."

    def lookup(self, indicator: Indicator, http: HttpClient,
               api_key: str | None) -> ProviderVerdict:
        value, kind = indicator.value, indicator.kind
        if not api_key:
            return ProviderVerdict(self.name, value, kind, NO_KEY,
                                   detail="no OTX API key configured")

        section = _SECTION[kind]
        url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general"
        resp = http.request("GET", url, headers={"X-OTX-API-KEY": api_key})

        if resp.status_code == 404:
            return ProviderVerdict(self.name, value, kind, NOT_FOUND,
                                   malicious=False, detail="no OTX record")
        if resp.status_code == 429:
            return ProviderVerdict(self.name, value, kind, RATE_LIMITED,
                                   detail="OTX rate limit reached")
        if not resp.ok or not isinstance(resp.json, dict):
            return ProviderVerdict(self.name, value, kind, ERROR,
                                   detail=f"OTX HTTP {resp.status_code}")

        info = resp.json.get("pulse_info") or {}
        count = int(info.get("count", 0) or 0)
        names = [p.get("name", "") for p in (info.get("pulses") or [])[:3]
                 if isinstance(p, dict)]
        link = f"https://otx.alienvault.com/indicator/{section.lower()}/{value}"
        return ProviderVerdict(
            self.name, value, kind,
            OK if count else CLEAN,
            malicious=count > 0,
            score=count,
            detections=f"{count} OTX pulse(s)" if count else "",
            label="; ".join(n for n in names if n),
            link=link)
