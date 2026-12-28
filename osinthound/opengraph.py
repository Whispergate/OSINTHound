"""BloodHound OpenGraph JSON emission from the workspace.

Nodes are workspace entities with kind-qualified stable ids such as
"OS_Domain:example.com"; edges are workspace edges whose evidence,
confidence, and likelihood ride as edge properties. Edges are never emitted
to endpoints absent from the workspace (no dangling nodes). The payload is
validated against the schema in schema/schema.json before export.
"""

from __future__ import annotations

import json

from osinthound import models
from osinthound.graph import build as build_workspace_graph
from osinthound.workspace import Workspace

# Node kinds, fixed here so the emitter and schema/schema.json cannot drift.
NODE_KINDS = (
    models.K_PERSON, models.K_ORG, models.K_EMAIL, models.K_PHONE,
    models.K_USERNAME, models.K_ACCOUNT, models.K_DOMAIN, models.K_SUBDOMAIN,
    models.K_IP, models.K_CERT, models.K_BREACH, models.K_LEAKED_FILE,
    models.K_CRYPTO_WALLET, models.K_LOCATION,
)

# Edge kinds, same contract as models.py and schema/schema.json.
EDGE_KINDS = (
    models.E_HAS_ACCOUNT, models.E_REGISTERS_EMAIL, models.E_BREACHED_IN,
    models.E_OWNS_DOMAIN, models.E_RESOLVES_TO, models.E_ISSUED_CERT_FOR,
    models.E_HOSTS_SERVICE, models.E_USES_EMAIL_PATTERN, models.E_WORKS_AT,
    models.E_LOCATED_AT, models.E_CONTROLS_WALLET, models.E_CROSS_REFERENCE,
)

DEFAULT_LIKELIHOOD = "roughly-even"
CONFIDENCE_LEVELS = ("low", "medium", "high")


def node_id(entity: models.Entity) -> str:
    """Kind-qualified stable node id, for example OS_Domain:example.com."""
    return f"{entity.kind}:{entity.key}"


def _clean(props: dict) -> dict:
    return {k: v for k, v in props.items() if v is not None and v != []}


def _node(entity: models.Entity) -> dict:
    attrs = dict(entity.attrs or {})
    likelihood = attrs.pop("likelihood", None) or DEFAULT_LIKELIHOOD
    props = _clean({
        "name": entity.display or entity.key,
        "confidence": entity.confidence,
        "likelihood": likelihood,
        **attrs,
    })
    return {"id": node_id(entity), "kinds": [entity.kind],
            "properties": props}


def build_graph(workspace: Workspace) -> dict:
    """Build the OpenGraph payload dict from workspace entities and edges."""
    graph = build_workspace_graph(workspace)
    ids = {eid: node_id(entity) for eid, entity in graph.nodes.items()}
    nodes = [_node(entity) for entity in graph.nodes.values()]
    nodes.sort(key=lambda n: n["id"])

    edges: dict[str, dict] = {}
    for edge in graph.edges:
        start = ids.get(edge["src"])
        end = ids.get(edge["dst"])
        if start is None or end is None:
            continue  # no dangling edges to endpoints outside the workspace
        props = _clean({
            "evidence": edge["evidence"],
            "confidence": edge["confidence"],
            "likelihood": edge["likelihood"],
        })
        edges[f"{edge['kind']}:{start}->{end}"] = {
            "id": f"{edge['kind']}:{start}->{end}",
            "kind": edge["kind"],
            "start": {"match_by": "id", "value": start},
            "end": {"match_by": "id", "value": end},
            "properties": props,
        }
    edge_list = [edges[key] for key in sorted(edges)]
    return {"graph": {"nodes": nodes, "edges": edge_list}}


def validate_payload(payload: dict, schema: dict | None = None) -> list[str]:
    """Return a list of problems with the payload; empty means it is valid.

    Structural checks always run: unique non-empty node ids, edges that
    reference emitted nodes, required properties, and kind vocabularies.
    When the parsed schema/schema.json is passed, node and edge kinds are
    additionally checked against it.
    """
    problems: list[str] = []
    graph = payload.get("graph") if isinstance(payload, dict) else None
    if not isinstance(graph, dict):
        return ["payload has no graph object"]
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        return ["graph must carry nodes and edges lists"]

    known_nodes = set(NODE_KINDS)
    known_edges = set(EDGE_KINDS)
    if schema:
        known_nodes = {k["name"] for k in schema.get("node_kinds", [])} or known_nodes
        known_edges = {k["name"] for k in schema.get("relationship_kinds", [])} or known_edges

    seen_ids: set[str] = set()
    for node in nodes:
        nid = node.get("id")
        if not nid:
            problems.append("node without id")
            continue
        if nid in seen_ids:
            problems.append(f"duplicate node id: {nid}")
        seen_ids.add(nid)
        kinds = node.get("kinds") or []
        if not kinds:
            problems.append(f"node {nid}: no kinds")
        for kind in kinds:
            if kind not in known_nodes:
                problems.append(f"node {nid}: unknown kind {kind}")
        props = node.get("properties") or {}
        for key in ("name", "confidence", "likelihood"):
            if not props.get(key):
                problems.append(f"node {nid}: missing property {key}")
        if props.get("confidence") not in CONFIDENCE_LEVELS:
            problems.append(f"node {nid}: confidence must be one of {CONFIDENCE_LEVELS}")
        if props.get("likelihood") not in models.LIKELIHOOD:
            problems.append(f"node {nid}: likelihood {props.get('likelihood')!r}"
                            " is not an ICD 203 term")

    for edge in edges:
        kind = edge.get("kind")
        if kind not in known_edges:
            problems.append(f"edge {edge.get('id')}: unknown kind {kind}")
        start, end = edge.get("start"), edge.get("end")
        # endpoints are match objects: {"match_by": "id", "value": node id}
        start_id = start.get("value") if isinstance(start, dict) else start
        end_id = end.get("value") if isinstance(end, dict) else end
        if start_id not in seen_ids or end_id not in seen_ids:
            problems.append(f"edge {edge.get('id')}: endpoint outside the graph")
        props = edge.get("properties") or {}
        for key in ("evidence", "confidence", "likelihood"):
            if not props.get(key):
                problems.append(f"edge {edge.get('id')}: missing property {key}")
        if props.get("confidence") not in CONFIDENCE_LEVELS:
            problems.append(f"edge {edge.get('id')}: confidence must be one of {CONFIDENCE_LEVELS}")
        if props.get("likelihood") not in models.LIKELIHOOD:
            problems.append(f"edge {edge.get('id')}: likelihood {props.get('likelihood')!r}"
                            " is not an ICD 203 term")
    return problems


def write_graph(payload: dict, path: str) -> str:
    """Write the OpenGraph payload to a JSON file. Returns the path."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=False)
    return path
