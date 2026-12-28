"""Graph model over the workspace: entities as nodes, edges with confidence.

Confidence propagation: an edge's confidence is the minimum of
its supporting evidence; corroboration from independent sources raises it.
The graph is what the BloodHound exporter and the MCP server both read.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from osinthound.models import Entity
from osinthound.workspace import Workspace

CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Graph:
    nodes: dict[int, Entity] = field(default_factory=dict)
    edges: list[dict] = field(default_factory=list)


def build(workspace: Workspace) -> Graph:
    graph = Graph()
    for entity in workspace.entities():
        graph.nodes[entity.id] = entity
    for edge in workspace.edges():
        graph.edges.append({
            "src": edge.src_id, "dst": edge.dst_id, "kind": edge.kind,
            "confidence": edge.confidence, "evidence": edge.evidence,
            "likelihood": edge.likelihood,
        })
    # Corroboration pass: same src/dst/kind pair evidenced by artifacts from
    # distinct sources bumps confidence one level.
    corroborated = _corroboration(workspace)
    for edge in graph.edges:
        pair = (edge["src"], edge["dst"], edge["kind"])
        sources = corroborated.get(pair, set())
        if len(sources) > 1:
            level = CONFIDENCE_ORDER.get(edge["confidence"], 0)
            edge["confidence"] = next(
                (c for c, v in CONFIDENCE_ORDER.items() if v == min(level + 1, 2)),
                edge["confidence"])
    return graph


def _corroboration(workspace: Workspace) -> dict[tuple[int, int, str], set[str]]:
    """Map edge pairs to the set of distinct artifact sources behind them."""
    out: dict[tuple[int, int, str], set[str]] = {}
    for artifact in workspace.artifacts():
        raw = artifact.raw or {}
        pair = raw.get("edge")
        # raw is free-form stored JSON: validate the shape before indexing so
        # one ragged artifact can't break every graph command
        if (isinstance(pair, (list, tuple)) and len(pair) == 3
                and all(isinstance(v, int) for v in pair[:2])):
            key = (pair[0], pair[1], str(pair[2]))
            out.setdefault(key, set()).add(artifact.source)
    return out


def neighbors(workspace: Workspace, entity_id: int,
              kinds: list[str] | None = None) -> list[tuple[Entity, dict]]:
    """Entities adjacent to entity_id, optionally filtered by edge kind."""
    graph = build(workspace)
    out = []
    for edge in graph.edges:
        if kinds and edge["kind"] not in kinds:
            continue
        if edge["src"] == entity_id and edge["dst"] in graph.nodes:
            out.append((graph.nodes[edge["dst"]], edge))
        elif edge["dst"] == entity_id and edge["src"] in graph.nodes:
            out.append((graph.nodes[edge["src"]], edge))
    return out
