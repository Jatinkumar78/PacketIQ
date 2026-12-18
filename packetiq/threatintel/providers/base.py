"""The provider contract.

A provider knows which indicator kinds it can answer for, whether it needs an API
key, and its free-tier rate. ``lookup`` takes one indicator, the shared HTTP client
and the resolved key, and returns a normalized ``ProviderVerdict`` — it must never
raise (the aggregator wraps it defensively regardless).
"""

from __future__ import annotations

from packetiq.threatintel.http import HttpClient
from packetiq.threatintel.models import Indicator, ProviderVerdict


class Provider:
    name: str = ""                       # stable id, also the keyvault id
    label: str = ""                      # human-readable name
    supports: frozenset[str] = frozenset()   # indicator kinds it can look up
    requires_key: bool = True
    per_minute: int = 0                  # free-tier rate; 0 = no limit applied
    note: str = ""                       # honest caveat surfaced to the user

    def lookup(self, indicator: Indicator, http: HttpClient,
               api_key: str | None) -> ProviderVerdict:
        raise NotImplementedError
