"""Email collector tests: posture, breach confirmation, harvest. Offline."""

from __future__ import annotations

import json
import pathlib

import pytest
from click.testing import CliRunner

from osinthound import models
from osinthound.collect import email as email_mod
from osinthound.collect.base import Collector
from osinthound.cli import main
from osinthound.netdns import TYPE_MX, TYPE_TXT

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "email"

HIBP_FIXTURE = (FIXTURES / "hibp_breaches_jane_example_com.json").read_bytes()
DDG_FIXTURE = (FIXTURES / "ddg_search.html").read_bytes()
HUNTER_FIXTURE = (FIXTURES / "hunter_domain.json").read_bytes()

# Allowlist enforced on stored breach records: confirm-only means the raw
# payload carries breach metadata, never credential or hash material.
HIBP_STORED_FIELDS = {"Name", "Title", "Domain", "BreachDate", "PwnCount",
                      "IsVerified", "IsSensitive", "DataClasses"}


@pytest.fixture()
def fake_dns(monkeypatch):
    def fake_resolve(name, qtype, server=None, timeout=3.0):
        if qtype == TYPE_MX and name == "example.com":
            return ["10 mail.example.com"]
        if qtype == TYPE_TXT and name == "example.com":
            return ["v=spf1 mx -all"]
        if qtype == TYPE_TXT and name == "_dmarc.example.com":
            return ["v=DMARC1; p=none"]
        return []

    monkeypatch.setattr(email_mod.netdns, "resolve", fake_resolve)


@pytest.fixture()
def hibp_key(monkeypatch):
    monkeypatch.setenv("OSINTHOUND_HIBP_API_KEY", "test-key-1234")


def _fake_http(monkeypatch, responder):
    def fake_http_get(self, url, headers=None, timeout=20.0):
        return responder(url)

    monkeypatch.setattr(Collector, "http_get", fake_http_get)


def _hibp_responder(email="jane@example.com"):
    def responder(url):
        if f"breachedaccount/{email}" in url:
            return 200, HIBP_FIXTURE
        return 404, b""

    return responder


def test_check_confirms_breaches_confirm_only(ws, monkeypatch, fake_dns,
                                              hibp_key):
    _fake_http(monkeypatch, _hibp_responder())
    with email_mod.EmailCollector(ws, args="check jane@example.com") as c:
        lines = c.check("jane@example.com")

    email = ws.get_entity(models.K_EMAIL, "jane@example.com")
    assert email is not None
    breaches = ws.entities(models.K_BREACH)
    assert {b.key for b in breaches} == {"example2024", "oldmail"}

    edges = [e for e in ws.edges() if e.kind == models.E_BREACHED_IN]
    assert len(edges) == 2
    assert all(e.evidence for e in edges)

    # every stored breach raw record is confirm-only: allowlisted fields,
    # no hashes, no credentials, no passwords anywhere in the payload
    for art in ws.artifacts():
        for field in art.raw:
            if art.source == "hibp":
                assert field in HIBP_STORED_FIELDS
        blob = json.dumps(art.raw).lower()
        for banned in ("password", "hash", "credential", "bcrypt", "sha1"):
            assert banned not in blob
    # breach entities carry the date, not credential data
    example2024 = ws.get_entity(models.K_BREACH, "example2024")
    assert example2024.attrs["breach_date"] == "2024-03-01"


def test_check_without_key_degrades_gracefully(ws, monkeypatch, fake_dns):
    monkeypatch.delenv("OSINTHOUND_HIBP_API_KEY", raising=False)
    _fake_http(monkeypatch, _hibp_responder())
    with email_mod.EmailCollector(ws, args="check jane@example.com") as c:
        lines = c.check("jane@example.com")

    assert any("skipped" in line for line in lines)
    email = ws.get_entity(models.K_EMAIL, "jane@example.com")
    errors = [a for a in ws.artifacts(email.id)
              if a.raw.get("error_type") == "collection_error"]
    assert len(errors) == 1 and errors[0].source == "hibp"
    assert ws.entities(models.K_BREACH) == []
    # the MX half still recorded
    assert any(a.source == "dns" for a in ws.artifacts(email.id))


def test_check_hibp_404_records_no_breach(ws, monkeypatch, fake_dns, hibp_key):
    _fake_http(monkeypatch, lambda url: (404, b""))
    with email_mod.EmailCollector(ws, args="check jane@example.com") as c:
        lines = c.check("jane@example.com")
    assert any("no known breaches" in line for line in lines)
    assert ws.entities(models.K_BREACH) == []
    email = ws.get_entity(models.K_EMAIL, "jane@example.com")
    no_breach = [a for a in ws.artifacts(email.id) if a.source == "hibp"]
    assert len(no_breach) == 1
    assert no_breach[0].likelihood == "very-unlikely"


def test_harvest_dns_search_and_hunter(ws, monkeypatch, fake_dns):
    _fake_http(monkeypatch, lambda url: (
        (200, DDG_FIXTURE) if "duckduckgo" in url else (404, b"")))
    with email_mod.EmailCollector(ws, args="harvest example.com") as c:
        lines = c.harvest("example.com")

    assert any("harvest: 4 addresses" in line for line in lines)
    emails = {e.key for e in ws.entities(models.K_EMAIL)}
    assert {"jane@example.com", "support@example.com",
            "info@example.com", "sales@example.com"} <= emails
    # unrelated addresses are not collected
    assert "someone@other.net" not in " ".join(emails)

    # SPF/DMARC posture recorded on the domain
    dom = ws.get_entity(models.K_DOMAIN, "example.com")
    posture = [a for a in ws.artifacts(dom.id) if a.source == "dns"
               and "spf" in a.raw]
    assert len(posture) == 1
    assert posture[0].raw["dmarc"] == ["v=DMARC1; p=none"]

    # cross-reference edges email <- domain with evidence
    xref = [e for e in ws.edges() if e.kind == models.E_CROSS_REFERENCE]
    assert len(xref) >= 4

    # hunter without a key is a recorded collection error, not a crash
    errors = [a for a in ws.artifacts(dom.id)
              if a.raw.get("error_type") == "collection_error"]
    assert any(a.source == "hunter_io" for a in errors)


def test_harvest_with_hunter_key(ws, monkeypatch, fake_dns, hibp_key):
    def responder(url):
        if "api.hunter.io" in url:
            return 200, HUNTER_FIXTURE
        return 404, b""

    monkeypatch.setenv("OSINTHOUND_HUNTER_IO_API_KEY", "hunter-key")
    _fake_http(monkeypatch, responder)
    with email_mod.EmailCollector(ws, args="harvest example.com") as c:
        lines = c.harvest("example.com")

    assert any("pattern {first}.{last}" in line for line in lines)
    assert ws.get_entity(models.K_EMAIL, "jane.doe@example.com") is not None
    dom = ws.get_entity(models.K_DOMAIN, "example.com")
    pattern_arts = [a for a in ws.artifacts(dom.id)
                    if a.raw.get("pattern")]
    assert len(pattern_arts) == 1
    # the artifact url never carries the API key
    assert "hunter-key" not in pattern_arts[0].url


def test_invalid_address_is_rejected_cleanly(ws, hibp_key):
    with email_mod.EmailCollector(ws, args="check not-an-email") as c:
        lines = c.check("not-an-email")
    assert any("not a valid email" in line for line in lines)
    assert ws.entities() == []


def test_cli_email_check(ws, monkeypatch, fake_dns, hibp_key):
    _fake_http(monkeypatch, _hibp_responder())
    result = CliRunner().invoke(main, ["email", "check", "jane@example.com"])
    assert result.exit_code == 0, result.output
    assert "confirmed breaches" in result.output


def test_cli_email_harvest(ws, monkeypatch, fake_dns):
    _fake_http(monkeypatch, lambda url: (
        (200, DDG_FIXTURE) if "duckduckgo" in url else (404, b"")))
    result = CliRunner().invoke(main, ["email", "harvest", "example.com"])
    assert result.exit_code == 0, result.output
    assert "harvest" in result.output
