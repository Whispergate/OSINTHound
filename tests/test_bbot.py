"""BBOT collector tests: event mapping, offline via a fixture output.json."""

from __future__ import annotations

import json
import pathlib

import pytest
from click.testing import CliRunner

from osinthound import models as m
from osinthound.collect import bbot as bbot_mod
from osinthound.collect.bbot import redact_finding
from osinthound.cli import main

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "bbot"

EVENTS = [
    {"type": "DNS_NAME", "id": "e1", "data": "vpn.acmerobotics.example",
     "tags": ["a-record"]},
    {"type": "DNS_NAME", "id": "e2", "data": "acmerobotics.example",
     "tags": []},
    {"type": "EMAIL_ADDRESS", "id": "e3",
     "data": "d.reyes@acmerobotics.example", "tags": []},
    {"type": "URL", "id": "e4", "data": {"url":
     "https://vpn.acmerobotics.example/login", "status": 200}, "tags": []},
    {"type": "OPEN_TCP_PORT", "id": "e5", "data":
     {"host": "vpn.acmerobotics.example", "port": 443}, "tags": []},
    {"type": "STORAGE_BUCKET", "id": "e6", "data":
     {"name": "acme-backups", "url": "https://acme-backups.s3.amazonaws.com/"},
     "tags": ["aws"]},
    {"type": "CODE_REPOSITORY", "id": "e7", "data":
     {"url": "https://github.com/dreyes/infra-tools"}, "tags": []},
    {"type": "SECRET", "id": "e8", "data":
     {"description": "AWS key in public repo",
      "secret": "AKIAIOSFODNN7EXAMPLE", "url":
      "https://github.com/dreyes/infra-tools"}, "tags": []},
    {"type": "ASN", "id": "e9", "data": {"asn": 64512}, "tags": []},
    {"type": "STORAGE_BUCKET", "id": "e10", "data":
     {"name": "ignored", "url": "https://x.invalid/"}, "tags": [],
     "omitted": True},
]


@pytest.fixture()
def bbot_run(monkeypatch, tmp_path: pathlib.Path):
    """Fake a bbot scan: run_tool writes the fixture output.json."""
    out_file = tmp_path / "scan" / "output.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(
        "\n".join(json.dumps(e) for e in EVENTS), encoding="utf-8")

    def fake_run_tool(name, args, timeout=120.0):
        assert name == "bbot"
        out_dir = args[args.index("-o") + 1]
        target_dir = pathlib.Path(out_dir) / "scan"
        target_dir.mkdir(parents=True, exist_ok=True)
        target_dir.joinpath("output.json").write_text(
            out_file.read_text(encoding="utf-8"), encoding="utf-8")
        return 0, "", ""

    monkeypatch.setattr(bbot_mod, "run_tool", fake_run_tool)


def test_bbot_maps_events_to_the_graph(ws, bbot_run):
    with bbot_mod.BbotCollector(ws, args="scan acmerobotics.example") as c:
        lines = c.collect("acmerobotics.example")
    assert any("mapped to the graph" in line for line in lines)

    subdomain = ws.get_entity(m.K_SUBDOMAIN, "vpn.acmerobotics.example")
    assert subdomain is not None
    cross_refs = [e for e in ws.edges() if e.kind == m.E_CROSS_REFERENCE]
    assert cross_refs, "discovered hosts must link back to the target"

    email = ws.get_entity(m.K_EMAIL, "d.reyes@acmerobotics.example")
    assert email is not None

    # every artifact has full provenance
    for artifact in ws.artifacts():
        assert artifact.source.startswith("bbot/")
        assert artifact.url and artifact.query
        assert artifact.likelihood in m.LIKELIHOOD


def test_bbot_secrets_are_confirm_only(ws, bbot_run):
    with bbot_mod.BbotCollector(ws, args="scan acmerobotics.example") as c:
        c.collect("acmerobotics.example")
    secret_artifacts = [a for a in ws.artifacts() if "secret" in a.tags]
    assert len(secret_artifacts) == 1
    finding = json.dumps(secret_artifacts[0].raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in finding, "secret value leaked"
    assert "redacted" in finding


def test_bbot_target_domain_is_not_duplicated(ws, bbot_run):
    with bbot_mod.BbotCollector(ws, args="scan acmerobotics.example") as c:
        c.collect("acmerobotics.example")
    domains = ws.entities(m.K_DOMAIN)
    assert len(domains) == 1  # the target itself, no self-cross-reference


def test_redact_finding_hashes_secret_values():
    finding = redact_finding({"secret": "hunter2", "url": "https://x"})
    assert finding["secret"].startswith("[redacted:")
    assert "hunter2" not in json.dumps(finding)
    assert finding["url"] == "https://x"


def test_cli_bbot_scan(ws, bbot_run):
    result = CliRunner().invoke(
        main, ["bbot", "scan", "acmerobotics.example"])
    assert result.exit_code == 0, result.output
    assert "mapped to the graph" in result.output


def test_cli_bbot_active_preset_requires_flag():
    result = CliRunner().invoke(
        main, ["bbot", "scan", "acmerobotics.example",
               "--preset", "web-screenshots"])
    assert result.exit_code != 0
    assert "--active" in result.output


def test_bbot_missing_tool_degrades(ws, monkeypatch):
    def fake_run_tool(name, args, timeout=120.0):
        return 127, "", "osinthound tools: 'bbot' not found on PATH"

    monkeypatch.setattr(bbot_mod, "run_tool", fake_run_tool)
    with bbot_mod.BbotCollector(ws, args="scan x") as c:
        lines = c.collect("acmerobotics.example")
    assert any("not installed" in line for line in lines)
