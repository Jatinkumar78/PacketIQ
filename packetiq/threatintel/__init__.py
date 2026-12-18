"""Threat-intelligence aggregator (PacketIQ 3.0, Phase 4).

An opt-in, offline-first layer that cross-references the capture's own indicators
(carved-file hashes, external IPs, resolved domains) against the bundled feeds and,
when the user supplies API keys, live providers (VirusTotal, AlienVault OTX), with
caching and per-provider rate limits. It never runs during ordinary analysis — a
lookup sends an indicator to a third party, so it waits for an explicit opt-in.
"""

from packetiq.threatintel.aggregator import (
    aggregate,
    default_providers,
    extract_indicators,
    to_payload,
)

__all__ = ["aggregate", "default_providers", "extract_indicators", "to_payload"]
