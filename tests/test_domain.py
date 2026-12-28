"""Domain collector tests: DNS + crt.sh, fully offline via fixtures."""

from __future__ import annotations

import json
import pathlib

import pytest
from click.testing import CliRunner

from osinthound import config as cfg
from osinthound import models
from osinthound.collect import domain as domain_mod
from osinthound.collect.base import Collector
from osinthound.cli import main
from osinthound.graph import build
from osinthound.netdns import TYPE_A, TYPE_MX, TYPE_NS, TYPE_TXT

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "domain"

DNS_ANSWERS = {
    TYPE_A: ["93.184.216.34", "93.184.216.35"],
    TYPE_MX: ["10 mail.example.com", "20 mail2.example.com"],
    TYPE_NS: ["a.iana-servers.net", "b.iana-servers.net"],
    TYPE_TXT: ["v=spf1 -all"],
}


@pytest.fixture()
def fake_dns(monkeypatch):
    def fake_resolve(name, qtype, server=None, timeout=3.0):
        if name != "example.com":
            return []
        return list(DNS_ANSWERS[qtype])

    monkeypatch.setattr(domain_mod.netdns, "resolve", fake_resolve)


@pytest.fixture()
def crtsh_fixture():
    return (FIXTURES / "crtsh_example_com.json").read_bytes()


def _fake_http_json(monkeypatch, responder):
    def fake_http_json(self, url, headers=None, timeout=20.0):
        return responder(url)

    monkeypatch.setattr(Collector, "http_json", fake_http_json)


def test_recon_builds_graph_offline(ws, monkeypatch, fake_dns, crtsh_fixture):
    _fake_http_json(monkeypatch, lambda url: (
        (200, json.loads(crtsh_fixture.decode())) if "crt.sh" in url
        else (404, None)))

    with domain_mod.DomainCollector(ws, args="recon example.com") as c:
        lines = c.collect("example.com")

    assert any("subdomains" in line for line in lines)

    # entities: 1 domain, 2 IPs, 2 subdomains (www + dev; wildcard stripped)
    domain = ws.get_entity(models.K_DOMAIN, "example.com")
    assert domain is not None
    assert len(ws.entities(models.K_IP)) == 2
    subs = {e.key for e in ws.entities(models.K_SUBDOMAIN)}
    assert subs == {"www.example.com", "dev.example.com"}
    # 3 crt.sh entries -> 3 distinct certificate entities
    assert len(ws.entities(models.K_CERT)) == 3

    # edges: domain -> IP resolves_to with evidence, cert -> domain
    edges = ws.edges()
    resolves = [e for e in edges if e.kind == models.E_RESOLVES_TO]
    assert len(resolves) == 2
    assert all(e.evidence for e in resolves)
    certs_for = [e for e in edges if e.kind == models.E_ISSUED_CERT_FOR]
    assert len(certs_for) == 3

    # every artifact carries full provenance: url, query, hash, likelihood
    for art in ws.artifacts():
        assert art.url and art.query
        assert art.likelihood in models.LIKELIHOOD
        assert art.reliability in models.RELIABILITY_GRADES

    # the graph layer reads the workspace: nodes and edges appear
    graph = build(ws)
    assert len(graph.nodes) == 1 + 2 + 2 + 3
    assert graph.edges


def test_recon_corroboration_via_edge_reference(ws, monkeypatch, fake_dns,
                                                crtsh_fixture):
    _fake_http_json(monkeypatch, lambda url: (
        (200, json.loads(crtsh_fixture.decode())) if "crt.sh" in url
        else (404, None)))
    with domain_mod.DomainCollector(ws, args="recon example.com") as c:
        c.collect("example.com")
    domain = ws.get_entity(models.K_DOMAIN, "example.com")
    # DNS artifacts reference their edge so graph.build can corroborate
    refs = [a.raw["edge"] for a in ws.artifacts(domain.id) if "edge" in a.raw]
    assert any(r[2] == models.E_RESOLVES_TO for r in refs)
    assert all(r[0] == domain.id for r in refs)


def test_certsh_unavailable_degrades_gracefully(ws, monkeypatch, fake_dns):
    _fake_http_json(monkeypatch, lambda url: (503, None))
    with domain_mod.DomainCollector(ws, args="recon example.com") as c:
        lines = c.collect("example.com")
    assert any("unavailable" in line for line in lines)
    domain = ws.get_entity(models.K_DOMAIN, "example.com")
    errors = [a for a in ws.artifacts(domain.id)
              if a.raw.get("error_type") == "collection_error"]
    assert len(errors) == 1
    assert errors[0].source == "crt.sh"
    # the run still produced the DNS half
    assert ws.entities(models.K_IP)


def test_cli_domain_recon(ws, monkeypatch, fake_dns, crtsh_fixture):
    _fake_http_json(monkeypatch, lambda url: (
        (200, json.loads(crtsh_fixture.decode())) if "crt.sh" in url
        else (404, None)))
    result = CliRunner().invoke(main, ["domain", "recon", "example.com"])
    assert result.exit_code == 0, result.output
    assert "subdomains" in result.output


def test_cli_domain_dns(ws, monkeypatch, fake_dns):
    result = CliRunner().invoke(main, ["domain", "dns", "example.com"])
    assert result.exit_code == 0, result.output
    assert "2 A" in result.output


# -- exposures: robots.txt and security.txt (active, level 3) ------------------

ROBOTS = b"User-agent: *\nDisallow: /admin\nDisallow: /internal-api\n"
SECURITY_TXT = (b"Contact: mailto:security@acmerobotics.example\n"
                b"Contact: tel:+15550100042\nExpires: 2027-01-01T00:00:00Z\n")


def _fake_http_get(monkeypatch, responder):
    def fake_http_get(self, url, headers=None, timeout=20.0):
        return responder(url)

    monkeypatch.setattr(Collector, "http_get", fake_http_get)


@pytest.fixture()
def level3(ws):
    """Raise the config's passive ceiling to 3 for active-collection tests."""
    cfg.init_config()
    path = cfg.config_path()
    text = path.read_text(encoding="utf-8").replace(
        "max_passive_level = 2", "max_passive_level = 3")
    path.write_text(text, encoding="utf-8")


def test_exposures_maps_contacts_to_entities(ws, monkeypatch, level3):
    _fake_http_get(monkeypatch, lambda url: (
        (200, ROBOTS) if url.endswith("/robots.txt")
        else (200, SECURITY_TXT)))
    with domain_mod.ExposureCollector(
            ws, args="exposures acmerobotics.example") as c:
        lines = c.collect("acmerobotics.example")
    assert any("robots.txt" in line for line in lines)
    email = ws.get_entity(models.K_EMAIL, "security@acmerobotics.example")
    assert email is not None
    phone = ws.get_entity(models.K_PHONE, "+15550100042")
    assert phone is not None
    dom = ws.get_entity(models.K_DOMAIN, "acmerobotics.example")
    cross_refs = [e for e in ws.edges() if e.kind == models.E_CROSS_REFERENCE]
    assert len(cross_refs) == 2  # email + phone both reference the domain
    # full provenance on both exposure artifacts
    sources = {a.source for a in ws.artifacts(dom.id)}
    assert {"robots.txt", "security.txt"} <= sources
    robots_artifact = next(a for a in ws.artifacts(dom.id)
                           if a.source == "robots.txt")
    assert robots_artifact.raw["disallow_paths"] == ["/admin", "/internal-api"]


def test_exposures_security_txt_wellknown_path_wins(ws, monkeypatch, level3):
    requested: list[str] = []

    def responder(url: str):
        requested.append(url)
        if url.endswith("/robots.txt"):
            return 404, b""
        if url.endswith("/.well-known/security.txt"):
            return 200, SECURITY_TXT
        return 404, b""

    _fake_http_get(monkeypatch, responder)
    with domain_mod.ExposureCollector(
            ws, args="exposures acmerobotics.example") as c:
        c.collect("acmerobotics.example")
    assert not any(url.endswith("/security.txt")
                   and "/.well-known/" not in url for url in requested)


def test_exposures_unavailable_degrades_gracefully(ws, monkeypatch, level3):
    _fake_http_get(monkeypatch, lambda url: (503, b""))
    with domain_mod.ExposureCollector(
            ws, args="exposures acmerobotics.example") as c:
        lines = c.collect("acmerobotics.example")
    assert any("robots.txt unavailable" in line for line in lines)
    dom = ws.get_entity(models.K_DOMAIN, "acmerobotics.example")
    errors = [a for a in ws.artifacts(dom.id)
              if a.raw.get("error_type") == "collection_error"]
    assert {e.source for e in errors} == {"robots.txt", "security.txt"}


def test_cli_exposures_requires_active_flag(ws, monkeypatch):
    result = CliRunner().invoke(main, ["domain", "exposures", "example.com"])
    assert result.exit_code != 0
    assert "--active" in result.output


def test_cli_exposures_active_still_needs_level_3_ceiling(ws, monkeypatch):
    # the base class enforces the config ceiling on top of the CLI flag
    result = CliRunner().invoke(
        main, ["domain", "exposures", "example.com", "--active"])
    assert result.exit_code != 0
    assert "passive-level-3" in result.output
