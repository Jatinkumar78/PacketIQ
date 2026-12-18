"""VirusTotal provider (public API v3).

Endpoints (``x-apikey`` header):
  hash   -> GET /api/v3/files/{sha256}
  ip     -> GET /api/v3/ip_addresses/{ip}
  domain -> GET /api/v3/domains/{domain}
The verdict reads ``data.attributes.last_analysis_stats`` (malicious / suspicious /
harmless / undetected / timeout) — "flagged" means malicious+suspicious > 0.

Implemented to VirusTotal's documented v3 contract and covered against fixture
responses; a live API key is needed to confirm end-to-end (no live call is made in
tests or during development). The public API is **non-commercial, ~4 lookups/min**.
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

_PATH = {HASH: "files", IP: "ip_addresses", DOMAIN: "domains"}
_GUI = {HASH: "file", IP: "ip-address", DOMAIN: "domain"}


class VirusTotalProvider(Provider):
    name = "virustotal"
    label = "VirusTotal"
    supports = frozenset({HASH, IP, DOMAIN})
    requires_key = True
    per_minute = 4      # public API free tier
    note = "VirusTotal public API — non-commercial use only, ~4 lookups/min."

    def lookup(self, indicator: Indicator, http: HttpClient,
               api_key: str | None) -> ProviderVerdict:
        value, kind = indicator.value, indicator.kind
        if not api_key:
            return ProviderVerdict(self.name, value, kind, NO_KEY,
                                   detail="no VirusTotal API key configured")

        url = f"https://www.virustotal.com/api/v3/{_PATH[kind]}/{value}"
        resp = http.request("GET", url, headers={"x-apikey": api_key})

        if resp.status_code == 404:
            return ProviderVerdict(self.name, value, kind, NOT_FOUND,
                                   malicious=False, detail="no VirusTotal record")
        if resp.status_code == 429:
            return ProviderVerdict(self.name, value, kind, RATE_LIMITED,
                                   detail="VirusTotal rate limit reached")
        if not resp.ok or not isinstance(resp.json, dict):
            return ProviderVerdict(self.name, value, kind, ERROR,
                                   detail=f"VirusTotal HTTP {resp.status_code}")

        stats = (((resp.json.get("data") or {}).get("attributes") or {})
                 .get("last_analysis_stats") or {})
        flagged = int(stats.get("malicious", 0) or 0) + int(stats.get("suspicious", 0) or 0)
        total = sum(int(v or 0) for v in stats.values())
        link = f"https://www.virustotal.com/gui/{_GUI[kind]}/{value}"
        return ProviderVerdict(
            self.name, value, kind,
            OK if flagged else CLEAN,
            malicious=flagged > 0,
            score=flagged,
            detections=f"{flagged}/{total} engines" if total else "",
            label="flagged by VirusTotal engines" if flagged else "",
            link=link)
