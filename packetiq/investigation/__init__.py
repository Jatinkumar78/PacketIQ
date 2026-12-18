"""Investigation graph (PacketIQ 3.0, Phase 5).

Turns one analysis into typed, evidence-linked entities and relationships (observed vs
inferred). Pure synthesis over values already extracted — the single builder feeds the web
graph view, the copilot context, the CLI panel and the evidence store.
"""

from __future__ import annotations

from packetiq.investigation.graph import build_graph
from packetiq.investigation.models import (
    GraphEdge,
    GraphNode,
    InvestigationGraph,
    to_payload,
)

__all__ = ["GraphEdge", "GraphNode", "InvestigationGraph", "build_graph", "to_payload"]
