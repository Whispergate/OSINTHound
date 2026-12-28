"""Tests for OpenGraph emission: node ids, edge wiring, payload validation."""

from __future__ import annotations

import json
import pathlib

import pytest

from osinthound import models
from osinthound.opengraph import (EDGE_KINDS, build_graph, node_id,
                                  validate_payload, write_graph)
from osinthound.workspace import Workspace

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture()
def populated(ws: Workspace) -> Workspace:
    """A small but complete workspace: person, org, emails, domain, IP,
    breach, plus edges covering several kinds."""
    person = ws.upsert_entity(models.K_PERSON, "jane doe", "Jane Doe",
                              confidence="high",
                              attrs={"role": "employee"})
    org = ws.upsert_entity(models.K_ORG, "acme corp", "Acme Corp",
                           confidence="medium")
    email = ws.upsert_entity(models.K_EMAIL, "Jane.Doe@acme.example",
                             "jane.doe@acme.example", confidence="high")
    domain = ws.upsert_entity(models.K_DOMAIN, "acme.example", "acme.example")
    ip = ws.upsert_entity(models.K_IP, "203.0.113.10", "203.0.113.10")
    breach = ws.upsert_entity(models.K_BREACH, "example-breach-2019",
                              "Example Breach 2019")
    ws.add_edge(person.id, org.id, models.E_WORKS_AT,
                "listed as employee in filing",
                confidence="high", likelihood="very-likely")
    ws.add_edge(org.id, domain.id, models.E_OWNS_DOMAIN,
                "RDAP registrant organization")
    ws.add_edge(domain.id, ip.id, models.E_RESOLVES_TO, "passive DNS A record")
    ws.add_edge(email.id, breach.id, models.E_BREACHED_IN,
                "confirmed in breach corpus by k-anonymity",
                confidence="high", likelihood="almost-certain")
    return ws


def test_node_ids_are_kind_qualified_and_stable(ws: Workspace):
    ws.upsert_entity(models.K_DOMAIN, "Example.COM", "Example.COM")
    ws.upsert_entity(models.K_DOMAIN, "example.com", "example.com again")
    payload = build_graph(ws)
    ids = [n["id"] for n in payload["graph"]["nodes"]]
    assert ids == ["OS_Domain:example.com"]  # deduped, normalized, qualified


def test_payload_structure(populated: Workspace):
    payload = build_graph(populated)
    graph = payload["graph"]
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert set(nodes) == {
        "OS_Person:jane doe", "OS_Org:acme corp", "OS_Email:jane.doe@acme.example",
        "OS_Domain:acme.example", "OS_IPAddress:203.0.113.10",
        "OS_Breach:example-breach-2019",
    }
    for node in nodes.values():
        assert node["kinds"] == [node["id"].split(":", 1)[0]]
        assert node["properties"]["name"]
        assert node["properties"]["confidence"] in ("low", "medium", "high")
        assert node["properties"]["likelihood"] in models.LIKELIHOOD


def test_edges_reference_existing_nodes_and_carry_evidence(populated: Workspace):
    payload = build_graph(populated)
    graph = payload["graph"]
    ids = {n["id"] for n in graph["nodes"]}
    for edge in graph["edges"]:
        assert edge["kind"] in EDGE_KINDS
        # endpoints are match objects referencing emitted node ids
        assert edge["start"]["match_by"] == "id"
        assert edge["end"]["match_by"] == "id"
        assert edge["start"]["value"] in ids and edge["end"]["value"] in ids
        props = edge["properties"]
        assert props["evidence"]
        assert props["confidence"] in ("low", "medium", "high")
        assert props["likelihood"] in models.LIKELIHOOD
    kinds = {(e["kind"], e["start"]["value"], e["end"]["value"])
             for e in graph["edges"]}
    assert ("OS_WorksAt", "OS_Person:jane doe", "OS_Org:acme corp") in kinds
    assert ("OS_BreachedIn", "OS_Email:jane.doe@acme.example",
            "OS_Breach:example-breach-2019") in kinds


def test_no_orphan_edges(populated: Workspace):
    payload = build_graph(populated)
    ids = {n["id"] for n in payload["graph"]["nodes"]}
    for edge in payload["graph"]["edges"]:
        assert edge["start"]["value"] in ids
        assert edge["end"]["value"] in ids


def test_validate_payload_clean_and_schema_covered(populated: Workspace):
    payload = build_graph(populated)
    assert validate_payload(payload) == []
    schema = json.loads((REPO_ROOT / "schema" / "schema.json").read_text(
        encoding="utf-8"))
    assert validate_payload(payload, schema) == []
    schema_nodes = {k["name"] for k in schema["node_kinds"]}
    schema_edges = {k["name"] for k in schema["relationship_kinds"]}
    assert schema_nodes == {
        models.K_PERSON, models.K_ORG, models.K_EMAIL, models.K_PHONE,
        models.K_USERNAME, models.K_ACCOUNT, models.K_DOMAIN,
        models.K_SUBDOMAIN, models.K_IP, models.K_CERT, models.K_BREACH,
        models.K_LEAKED_FILE, models.K_CRYPTO_WALLET, models.K_LOCATION}
    assert schema_edges == {
        models.E_HAS_ACCOUNT, models.E_REGISTERS_EMAIL, models.E_BREACHED_IN,
        models.E_OWNS_DOMAIN, models.E_RESOLVES_TO, models.E_ISSUED_CERT_FOR,
        models.E_HOSTS_SERVICE, models.E_USES_EMAIL_PATTERN,
        models.E_WORKS_AT, models.E_LOCATED_AT, models.E_CONTROLS_WALLET,
        models.E_CROSS_REFERENCE}


def test_validate_payload_flags_tampered_edges(populated: Workspace):
    payload = build_graph(populated)
    payload["graph"]["edges"].append({
        "id": "bad", "kind": "OS_NotAnEdge",
        "start": "OS_Person:jane doe", "end": "OS_Ghost:nowhere",
        "properties": {}})
    problems = validate_payload(payload)
    assert any("unknown kind" in p for p in problems)
    assert any("endpoint outside the graph" in p for p in problems)


def test_validate_payload_flags_missing_properties(populated: Workspace):
    payload = build_graph(populated)
    payload["graph"]["nodes"][0]["properties"].pop("confidence")
    problems = validate_payload(payload)
    assert any("missing property confidence" in p for p in problems)


def test_write_graph_roundtrip(populated: Workspace, tmp_path: pathlib.Path):
    payload = build_graph(populated)
    out = tmp_path / "payload.json"
    write_graph(payload, out)
    assert json.loads(out.read_text(encoding="utf-8")) == payload


def test_empty_workspace_produces_empty_graph(ws: Workspace):
    payload = build_graph(ws)
    assert payload == {"graph": {"nodes": [], "edges": []}}
    assert validate_payload(payload) == []
