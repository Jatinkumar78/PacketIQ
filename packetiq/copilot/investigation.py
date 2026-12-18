"""Human-readable rendering of the investigation graph.

One formatter over the graph payload, shared by the CLI panel and both copilot context
builders so they never disagree — the same discipline the file, host-identity, credential
and threat-intel views already follow. It states only what the graph actually holds and is
careful to mark the inferred edges as inferred.

ASCII only (``->`` not an arrow glyph), so the CLI panel is safe on the Windows code page.
"""

from __future__ import annotations


def _node_names(nodes: list[dict]) -> dict[tuple[str, str], str]:
    """Map each (type, value) to the best display name — its label, else its value."""
    return {(str(n.get("type") or ""), str(n.get("value") or "")):
            (n.get("label") or n.get("value") or "") for n in nodes}


def investigation_lines(payload: dict | None) -> list[str]:
    """Flat lines: a summary, the attack edges, the identity edges, then a capped sample
    of file and DNS edges. Empty when the graph has nothing."""
    payload = payload or {}
    nodes = payload.get("nodes") or []
    edges = payload.get("edges") or []
    if not nodes and not edges:
        return []

    stats = payload.get("stats") or {}
    by_type = stats.get("by_type") or {}
    names = _node_names(nodes)

    def name(entity_type: str, value: str) -> str:
        return names.get((entity_type, value)) or value

    type_summary = ", ".join(f"{count} {etype}" for etype, count in sorted(by_type.items()))
    lines = [
        f"{stats.get('entities', len(nodes))} entities ({type_summary or 'none'}); "
        f"{stats.get('relationships', len(edges))} relationships, "
        f"{stats.get('inferred', 0)} inferred."
    ]

    groups: dict[str, list[dict]] = {}
    for edge in edges:
        groups.setdefault(edge.get("rel_type", ""), []).append(edge)

    for edge in groups.get("attacked", []):
        attrs = edge.get("attributes") or {}
        kinds = ", ".join(attrs.get("event_types") or []) or "activity"
        lines.append(
            f"ATTACKED: {name('ip', edge['src_value'])} -> {name('ip', edge['dst_value'])} "
            f"({kinds}; {attrs.get('severity', '')}) [inferred]")
    for edge in groups.get("authenticated_to", []):
        attrs = edge.get("attributes") or {}
        lines.append(
            f"AUTH: {name('user', edge['src_value'])} -> {name('ip', edge['dst_value'])} "
            f"({attrs.get('protocol', '')})")
    for edge in groups.get("member_of", []):
        lines.append(
            f"MEMBER: {name('user', edge['src_value'])} in {name('domain', edge['dst_value'])}")

    file_edges = groups.get("served_file", []) + groups.get("downloaded_file", [])
    for edge in file_edges[:8]:
        verb = "served" if edge.get("rel_type") == "served_file" else "downloaded"
        attrs = edge.get("attributes") or {}
        shown = attrs.get("name") or (edge["dst_value"][:12] + "...")
        lines.append(f"FILE: {name('ip', edge['src_value'])} {verb} {shown}")
    dns_edges = groups.get("resolved_to", [])
    for edge in dns_edges[:8]:
        lines.append(
            f"DNS: {name('domain', edge['src_value'])} -> {name('ip', edge['dst_value'])}")

    extra = max(0, len(file_edges) - 8) + max(0, len(dns_edges) - 8)
    if extra:
        lines.append(f"... and {extra} more file/DNS relationship(s).")
    return lines


def investigation_section(payload: dict | None) -> str:
    """The copilot-context block. Empty string when the graph has nothing."""
    lines = investigation_lines(payload)
    if not lines:
        return ""
    out = [
        "=== INVESTIGATION GRAPH (entities & relationships) ===",
        "  Typed entities and relationships synthesised from this capture. An 'inferred' "
        "edge (attacked) restates a detection finding; every other edge is a fact observed "
        "on the wire (a DNS answer, a file transfer, an authenticated principal).",
    ]
    out.extend(f"  {line}" for line in lines)
    return "\n".join(out)
