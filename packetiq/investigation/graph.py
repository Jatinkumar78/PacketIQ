"""Build the investigation graph for one analysis.

Pure synthesis over values PacketIQ has already extracted — no new pass over the capture
and no fabrication. The result is an :class:`~packetiq.investigation.models.InvestigationGraph`
of typed entities and typed, provenance-tagged relationships:

* ``attacked`` (ip → ip) is **inferred** — it restates the detection events, which are the
  engine's interpretation of the traffic, not a raw packet field.
* every other edge is **observed** — a DNS answer, a carved file transfer, or an
  NTLM/Kerberos principal, each read directly off the wire.

The single builder feeds all four surfaces (web graph view, copilot context, CLI panel and
the evidence store), so there is one definition of what a relationship means.
"""

from __future__ import annotations

import re

from packetiq.investigation.models import (
    ATTACKED,
    AUTHENTICATED_TO,
    DOMAIN,
    DOWNLOADED_FILE,
    FILE,
    IP,
    MEMBER_OF,
    RESOLVED_TO,
    SERVED_FILE,
    USER,
    GraphEdge,
    GraphNode,
    InvestigationGraph,
)

# Rank severities so an (attacker → target) edge can report the worst event it covers,
# keyed by the string form so the builder needs no import from the detection package.
_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

# The realm inside a hashcat AS-REP string: ``$krb5asrep$23$user@REALM:...``.
_ASREP_REALM = re.compile(r"\$krb5asrep\$\d+\$[^@]+@([^:$]+)")


def _get(obj, name, default):
    """A field off the analysis result (always an object at the call sites); ``default``
    when it is missing or falsy."""
    return getattr(obj, name, default) or default


def _enum(value) -> str:
    """The upper-case string form of an EventType/Severity member or plain value."""
    return str(getattr(value, "value", value) or "").upper()


def _norm_user(name: str) -> str:
    """Normalise a principal to a bare, lower-case account so the same person recovered
    from WinRM (``DOMAIN\\user``) and Kerberos (``user``/``user@REALM``) is one node."""
    account = str(name or "").strip()
    if "\\" in account:
        account = account.split("\\", 1)[1]
    if "@" in account:
        account = account.split("@", 1)[0]
    return account.lower()


class _Builder:
    """Accumulates deduplicated nodes and edges; every edge first ensures both of its
    endpoints exist as nodes, so a persisted edge can never dangle."""

    def __init__(self) -> None:
        self._nodes: dict[tuple[str, str], GraphNode] = {}
        self._edges: dict[tuple[str, str, str, str, str], GraphEdge] = {}

    def node(self, type_: str, value, *, label: str = "", attributes: dict | None = None) -> None:
        value = str(value or "")
        if not value:
            return
        existing = self._nodes.get((type_, value))
        if existing is None:
            self._nodes[(type_, value)] = GraphNode(
                type=type_, value=value, label=label or "", attributes=dict(attributes or {})
            )
            return
        # Enrich an already-recorded node: fill a missing label, merge truthy attributes.
        if label and not existing.label:
            existing.label = label
        for k, v in (attributes or {}).items():
            if v or k not in existing.attributes:
                existing.attributes[k] = v

    def edge(self, st, sv, dt, dv, rel, *, observed: bool, attributes: dict | None = None) -> None:
        sv, dv = str(sv or ""), str(dv or "")
        if not sv or not dv:
            return
        self.node(st, sv)
        self.node(dt, dv)
        key = (st, sv, dt, dv, rel)
        if key not in self._edges:
            self._edges[key] = GraphEdge(st, sv, dt, dv, rel, observed=observed,
                                         attributes=dict(attributes or {}))

    def graph(self) -> InvestigationGraph:
        return InvestigationGraph(nodes=list(self._nodes.values()), edges=list(self._edges.values()))


def _add_attack_edges(b: _Builder, events) -> None:
    """One (attacker → target) ``attacked`` edge per ordered IP pair, folding every
    detection between them (types, worst severity, ports). INFERRED: a detection is the
    engine's reading of the traffic."""
    grouped: dict[tuple[str, str], dict] = {}
    for e in events:
        src = str(getattr(e, "src_ip", "") or "")
        dst = str(getattr(e, "dst_ip", "") or "")
        if not src or not dst or src == dst:
            continue
        g = grouped.setdefault(
            (src, dst), {"types": set(), "sev": "INFO", "count": 0, "ports": set(), "protos": set()}
        )
        g["types"].add(_enum(e.event_type))
        g["count"] += 1
        sev = _enum(e.severity)
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(g["sev"], 0):
            g["sev"] = sev
        port = getattr(e, "dst_port", None)
        if port:
            g["ports"].add(int(port))
        proto = str(getattr(e, "protocol", "") or "")
        if proto:
            g["protos"].add(proto)
    for (src, dst), g in grouped.items():
        b.edge(IP, src, IP, dst, ATTACKED, observed=False, attributes={
            "event_types": sorted(t for t in g["types"] if t),
            "severity": g["sev"],
            "count": g["count"],
            "dst_ports": sorted(g["ports"]),
            "protocols": sorted(g["protos"]),
        })


def _add_dns(b: _Builder, dns_resolutions: dict) -> None:
    """``domain → ip`` ``resolved_to`` edges from the observed DNS answers."""
    for ip, domains in dns_resolutions.items():
        ip = str(ip or "")
        if not ip:
            continue
        for d in domains or []:
            d = str(d or "")
            if d:
                b.edge(DOMAIN, d, IP, ip, RESOLVED_TO, observed=True)


def _add_files(b: _Builder, file_transfers) -> None:
    """``ip → file`` edges (``served_file`` for the server side, ``downloaded_file`` for
    the client) from the carved transfers, keyed by SHA-256."""
    files = file_transfers.get("files", []) if isinstance(file_transfers, dict) else []
    for f in files or []:
        sha = str(f.get("sha256") or "")
        if not sha:
            continue
        b.node(FILE, sha, label=f.get("malware_label") or f.get("file_type") or "", attributes={
            "name": f.get("name", ""),
            "size": int(f.get("size", 0) or 0),
            "malicious": bool(f.get("malicious", False)),
        })
        server = str(f.get("server") or "")
        if server:
            b.edge(IP, server, FILE, sha, SERVED_FILE, observed=True,
                   attributes={"name": f.get("name", ""), "port": f.get("server_port")})
        client = str(f.get("client") or "")
        if client:
            b.edge(IP, client, FILE, sha, DOWNLOADED_FILE, observed=True,
                   attributes={"name": f.get("name", "")})


def _add_identities(b: _Builder, winrm: dict, kerberos: dict) -> None:
    """``user`` nodes plus ``member_of`` (→ domain) and ``authenticated_to`` (→ target ip)
    edges, from the NTLM/WinRM and Kerberos principals observed on the wire."""
    targets = [str(t) for t in (winrm.get("targets") or []) if str(t)]
    for acct in winrm.get("accounts") or []:
        user = str(acct.get("user") or "")
        if not user:
            continue
        domain = str(acct.get("domain") or "")
        value = _norm_user(user)
        label = f"{domain}\\{user}" if domain else user
        b.node(USER, value, label=label,
               attributes={"domain": domain, "workstation": acct.get("workstation", "")})
        if domain:
            b.edge(USER, value, DOMAIN, domain, MEMBER_OF, observed=True)
        for t in targets:
            b.edge(USER, value, IP, t, AUTHENTICATED_TO, observed=True,
                   attributes={"protocol": "WinRM/NTLM"})

    for acct in kerberos.get("valid_accounts") or {}:
        b.node(USER, _norm_user(acct), label=str(acct), attributes={"confirmed_in_ad": True})
    for acct, digest in (kerberos.get("asrep_hashes") or {}).items():
        realm_match = _ASREP_REALM.search(str(digest or ""))
        realm = realm_match.group(1) if realm_match else ""
        b.node(USER, _norm_user(acct), label=str(acct), attributes={"asrep_roastable": True})
        if realm:
            b.edge(USER, _norm_user(acct), DOMAIN, realm, MEMBER_OF, observed=True)


def _apply_host_labels(b: _Builder, host_names: dict) -> None:
    """Give an IP node the hostname PacketIQ resolved for it (SNI / HTTP Host / PTR)."""
    for ip, name in host_names.items():
        node = b._nodes.get((IP, str(ip or "")))
        if node is not None and name and not node.label:
            node.label = str(name)


def _apply_threat_intel(b: _Builder, threat_intel: dict) -> None:
    """Annotate (never create) a node a threat-intel lookup flagged as malicious, so the
    graph view can highlight it. Only entities already in the graph are touched."""
    for indicator in threat_intel.get("indicators", []) or []:
        if not indicator.get("malicious"):
            continue
        value = str(indicator.get("indicator") or "")
        kind = indicator.get("kind")
        type_ = {"ip": IP, "domain": DOMAIN, "hash": FILE}.get(kind)
        node = b._nodes.get((type_, value)) if type_ else None
        if node is not None:
            node.attributes["malicious"] = True
            node.attributes["threat_flagged_by"] = int(indicator.get("flagged_by", 0) or 0)


def build_graph(result, events=None, chains=None) -> InvestigationGraph:
    """Synthesise the investigation graph for one analysis.

    ``result`` is the in-memory analysis result (an object); ``events`` are the
    DetectionEvent objects. ``chains`` is accepted for a stable signature but the attack
    structure is already captured per (attacker, target) pair from the events.
    """
    b = _Builder()
    _add_attack_edges(b, events or [])
    _add_dns(b, _get(result, "dns_resolutions", {}))
    _add_files(b, _get(result, "file_transfers", {}))
    _add_identities(b, _get(result, "winrm", {}), _get(result, "kerberos", {}))
    _apply_host_labels(b, _get(result, "host_names", {}))
    _apply_threat_intel(b, _get(result, "threat_intel", {}))
    return b.graph()
