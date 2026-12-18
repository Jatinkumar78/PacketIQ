"""Normalized data model for the threat-intelligence aggregator (PacketIQ 3.0,
Phase 4).

Every provider — the bundled offline feeds and each live API — returns the same
``ProviderVerdict`` shape, so the aggregator, the CLI panel, the web view and the
copilot never have to special-case a source. A verdict never asserts more than the
provider actually said: ``malicious`` is ``None`` when the provider could not judge,
and ``status`` always records *why* (no key, rate limited, not found, …).
"""

from __future__ import annotations

from dataclasses import dataclass, field

# ── indicator kinds ───────────────────────────────────────────────────────────
HASH = "hash"
IP = "ip"
DOMAIN = "domain"

# ── verdict status (why a lookup produced what it did) ────────────────────────
OK = "ok"                    # provider has a record and flagged the indicator
CLEAN = "clean"              # provider has a record, no detections
NOT_FOUND = "not_found"      # provider has no record of the indicator
NO_KEY = "no_key"            # provider needs an API key that is not configured
RATE_LIMITED = "rate_limited"  # the provider's free-tier limit was reached
ERROR = "error"              # the lookup failed (HTTP / parse / exception)


@dataclass
class Indicator:
    """One thing to look up, drawn from the capture's own evidence."""

    value: str
    kind: str   # HASH | IP | DOMAIN


@dataclass
class ProviderVerdict:
    """One provider's answer about one indicator."""

    provider: str
    indicator: str
    kind: str
    status: str                      # one of the status constants above
    malicious: bool | None = None    # None = provider could not judge
    score: int | None = None         # detections / pulses; None when N/A
    detections: str = ""             # e.g. "12/70 engines", "3 OTX pulses"
    label: str = ""                  # malware family / reason, when given
    link: str = ""                   # permalink to the provider's own report
    detail: str = ""                 # human note, especially for non-OK status


@dataclass
class AggregatedIndicator:
    """Every provider's verdicts for one indicator, plus an honest consensus:
    ``malicious`` is true iff at least one provider flagged it, and ``flagged_by``
    says how many — never a fabricated blended score."""

    indicator: str
    kind: str
    malicious: bool
    flagged_by: int
    sources: list = field(default_factory=list)   # list[ProviderVerdict]


@dataclass
class ThreatIntelResult:
    """The whole aggregation for one capture."""

    indicators: list = field(default_factory=list)        # list[AggregatedIndicator]
    providers_used: list = field(default_factory=list)    # provider names actually queried
    providers_skipped: dict = field(default_factory=dict)  # name -> reason
    stats: dict = field(default_factory=dict)             # counts for the summary line
