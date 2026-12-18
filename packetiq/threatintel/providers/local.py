"""The bundled-feed provider — PacketIQ's own offline IOC store as a first-class
threat-intel source.

This is what makes the aggregator "a provider abstraction over the existing feed
layer": it needs no key and no network, works in a fully air-gapped run, and is the
one source these tests exercise end-to-end. The live providers sit beside it.
"""

from __future__ import annotations

from packetiq.enrichment.feeds import IOCStore, load_store
from packetiq.threatintel.http import HttpClient
from packetiq.threatintel.models import (
    DOMAIN,
    HASH,
    IP,
    NOT_FOUND,
    OK,
    Indicator,
    ProviderVerdict,
)
from packetiq.threatintel.providers.base import Provider


class LocalFeedProvider(Provider):
    name = "local-feeds"
    label = "PacketIQ bundled feeds"
    supports = frozenset({HASH, IP, DOMAIN})
    requires_key = False
    per_minute = 0
    note = "Offline — the abuse.ch / Spamhaus / Tor feeds shipped with PacketIQ."

    def __init__(self, store: IOCStore | None = None):
        self._store = store if store is not None else load_store()

    def lookup(self, indicator: Indicator, http: HttpClient,
               api_key: str | None) -> ProviderVerdict:
        value = indicator.value
        if indicator.kind == HASH:
            hit = self._store.lookup_hash(value)
        elif indicator.kind == IP:
            hit = self._store.lookup_ip(value)
        else:
            hit = self._store.lookup_domain(value)

        if hit is None:
            return ProviderVerdict(
                self.name, value, indicator.kind, NOT_FOUND,
                malicious=False, detail="not in the bundled feeds")
        return ProviderVerdict(
            self.name, value, indicator.kind, OK,
            malicious=True, label=hit.label,
            detections=hit.source, detail=f"{hit.source}: {hit.label}")
