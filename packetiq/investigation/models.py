"""Data model for the investigation graph (PacketIQ 3.0, Phase 5).

Pure dataclasses — no I/O, no SQLAlchemy — so the graph can be built, serialised and
unit-tested on its own. The graph turns one analysis into typed **entities** (nodes) and
typed **relationships** (edges), each carrying a provenance flag:

* ``observed`` — a fact read directly off the wire (a DNS answer, a carved file transfer,
  an NTLM/Kerberos principal, a connection that happened).
* **inferred** (``observed=False``) — a conclusion the detection/correlation engine drew
  *about* observed traffic (``attacked`` edges restate detection events, which are an
  interpretation, not a raw packet field).

Nothing here is fabricated: every node and edge is built from a value an extractor or the
engine already produced (see :mod:`packetiq.investigation.graph`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

# ── entity (node) types — mirror evidence_entity.entity_type ──────────────────
IP = "ip"
HOST = "host"
DOMAIN = "domain"
USER = "user"
FILE = "file"

# ── relationship (edge) types ─────────────────────────────────────────────────
ATTACKED = "attacked"              # ip → ip   (INFERRED: from detection events)
RESOLVED_TO = "resolved_to"        # domain → ip   (observed: a DNS answer)
SERVED_FILE = "served_file"        # ip → file   (observed: carved from a transfer)
DOWNLOADED_FILE = "downloaded_file"  # ip → file (observed: the receiving side)
AUTHENTICATED_TO = "authenticated_to"  # user → ip (observed: WinRM/NTLM/Kerberos)
MEMBER_OF = "member_of"            # user → domain (observed: the auth realm/domain)


@dataclass
class GraphNode:
    """One typed entity. ``observed`` is True for every node — the graph only ever
    records entities that actually appeared in the capture; inference lives on edges."""

    type: str
    value: str
    label: str = ""
    observed: bool = True
    attributes: dict = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str]:
        return (self.type, self.value)


@dataclass
class GraphEdge:
    """A typed, directed edge between two entities, with its provenance flag."""

    src_type: str
    src_value: str
    dst_type: str
    dst_value: str
    rel_type: str
    observed: bool = True
    attributes: dict = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str, str, str, str]:
        return (self.src_type, self.src_value, self.dst_type, self.dst_value, self.rel_type)


@dataclass
class InvestigationGraph:
    """The entities and relationships synthesised from one analysis."""

    nodes: list[GraphNode] = field(default_factory=list)
    edges: list[GraphEdge] = field(default_factory=list)


def to_payload(graph: InvestigationGraph) -> dict:
    """A JSON-ready dict of the graph — the single shape used by the web view, the
    copilot context and (via the serializers) the evidence store."""
    by_type: dict[str, int] = {}
    for n in graph.nodes:
        by_type[n.type] = by_type.get(n.type, 0) + 1
    by_rel: dict[str, int] = {}
    inferred = 0
    for e in graph.edges:
        by_rel[e.rel_type] = by_rel.get(e.rel_type, 0) + 1
        if not e.observed:
            inferred += 1
    return {
        "nodes": [asdict(n) for n in graph.nodes],
        "edges": [asdict(e) for e in graph.edges],
        "stats": {
            "entities": len(graph.nodes),
            "relationships": len(graph.edges),
            "inferred": inferred,
            "by_type": by_type,
            "by_rel": by_rel,
        },
    }
