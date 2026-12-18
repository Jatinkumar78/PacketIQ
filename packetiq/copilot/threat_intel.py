"""Human-readable rendering of the threat-intel aggregation.

One formatter over the aggregator's JSON payload, shared by the CLI panel and both
copilot context builders so they never disagree — the same discipline the file,
host-identity and credential views already follow. It states only what a source
actually reported and always names which providers were skipped and why.
"""

from __future__ import annotations

_LABELS = {"local-feeds": "bundled feeds", "virustotal": "VirusTotal", "otx": "OTX"}


def _provider_label(name: str) -> str:
    return _LABELS.get(name, name)


def threat_intel_lines(payload: dict | None) -> list[str]:
    """Flat lines: a summary, each flagged indicator with its sources, and any
    providers that were not queried. Empty when nothing was checked."""
    payload = payload or {}
    indicators = payload.get("indicators") or []
    skipped = payload.get("providers_skipped") or {}
    if not indicators and not skipped:
        return []

    stats = payload.get("stats") or {}
    used = payload.get("providers_used") or []
    lines = [
        f"Checked {stats.get('indicators', len(indicators))} capture indicator(s) "
        f"against {', '.join(_provider_label(p) for p in used) or 'no providers'}; "
        f"{stats.get('flagged', 0)} flagged."
    ]
    for item in indicators:
        if not item.get("malicious"):
            continue
        srcs = []
        for verdict in item.get("sources", []):
            if not verdict.get("malicious"):
                continue
            tag = verdict.get("detections") or verdict.get("label") or "flagged"
            srcs.append(f"{_provider_label(verdict.get('provider', ''))} ({tag})")
        lines.append(
            f"{item.get('kind', '')} {item.get('indicator', '')} — flagged by "
            f"{item.get('flagged_by', 0)}: {', '.join(srcs)}")
    if skipped:
        lines.append("Not queried: " + ", ".join(
            f"{_provider_label(name)} ({why})" for name, why in sorted(skipped.items())))
    return lines


def threat_intel_section(payload: dict | None) -> str:
    """The copilot-context block. Empty string when nothing was checked."""
    lines = threat_intel_lines(payload)
    if not lines:
        return ""
    out = [
        "=== THREAT INTELLIGENCE (opt-in, multi-source) ===",
        "  Indicators from THIS capture, cross-referenced against the bundled feeds "
        "and any configured live providers. 'flagged' means at least one source "
        "lists it; cite each source's own report to confirm, and note VirusTotal's "
        "public API is non-commercial.",
    ]
    out.extend(f"  {line}" for line in lines)
    return "\n".join(out)
