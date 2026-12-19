"""Human-readable rendering of the response plan (Phase 7).

One formatter over the plan payload, shared by the CLI panel and both copilot context
builders so they never disagree — the same discipline the file, host-identity, threat-intel
and investigation views already follow. It states only what the plan holds and always
carries the advisory, out-of-band disclaimer so no reader (or model) thinks PacketIQ
enforced anything.

ASCII only, so the CLI panel is safe on the Windows code page.
"""

from __future__ import annotations

_HEADER = "=== RESPONSE PLAN (advisory, out-of-band) ==="
_CAP = 15


def response_lines(payload: dict | None) -> list[str]:
    """A summary line then one line per recommended action (capped). Empty when the
    plan has no actions."""
    payload = payload or {}
    actions = payload.get("actions") or []
    if not actions:
        return []

    stats = payload.get("stats") or {}
    by_level = stats.get("by_level") or {}
    total = stats.get("total", len(actions))
    lines = [
        f"Recommended {total} out-of-band action(s): "
        f"{by_level.get('L1', 0)} automatic, {by_level.get('L2', 0)} supervised, "
        f"{by_level.get('L3', 0)} human-approval. Advisory only - PacketIQ does not enforce."
    ]
    for a in actions[:_CAP]:
        lines.append(
            f"  [{a.get('level', '')} {a.get('kind', '')}] {a.get('target', '')} "
            f"({a.get('severity', '')}): {a.get('rationale', '')}"
        )
    if len(actions) > _CAP:
        lines.append(f"  ... and {len(actions) - _CAP} more action(s)")
    return lines


def response_section(payload: dict | None) -> str:
    """The plan as a context section: header, the disclaimer, then the action lines.
    Empty string when there is nothing to recommend."""
    lines = response_lines(payload)
    if not lines:
        return ""
    body = [_HEADER]
    notice = (payload or {}).get("notice")
    if notice:
        body.append(notice)
    body.extend(lines)
    return "\n".join(body)
