"""Username collector tests: platform enumeration, offline via fixtures."""

from __future__ import annotations

import pathlib

import pytest
from click.testing import CliRunner

from osinthound import models
from osinthound.collect import username as username_mod
from osinthound.collect.base import Collector
from osinthound.cli import main

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "username"
GITHUB_FIXTURE = (FIXTURES / "github_profile.html").read_bytes()
GITLAB_FIXTURE = (FIXTURES / "gitlab_profile.html").read_bytes()


def _fake_http(monkeypatch, responder):
    def fake_http_get(self, url, headers=None, timeout=20.0):
        return responder(url)

    monkeypatch.setattr(Collector, "http_get", fake_http_get)


@pytest.fixture()
def platform_http(monkeypatch):
    """github + gitlab present, reddit absent, twitch-style 403 elsewhere."""
    def responder(url):
        if url == "https://github.com/johndoe":
            return 200, GITHUB_FIXTURE
        if url == "https://gitlab.com/johndoe":
            return 200, GITLAB_FIXTURE
        if url == "https://www.reddit.com/user/johndoe/":
            return 404, b""
        if "keybase.io" in url:
            return 403, b"blocked"
        return 404, b""

    _fake_http(monkeypatch, responder)


def test_enum_finds_profiles_and_stays_unverified(ws, platform_http):
    with username_mod.UsernameCollector(ws, args="enum johndoe") as c:
        lines = c.collect("johndoe")
    assert any("2 platform profiles" in line for line in lines)

    user = ws.get_entity(models.K_USERNAME, "johndoe")
    assert user is not None

    accounts = ws.entities(models.K_ACCOUNT)
    assert {a.key for a in accounts} == {"github:johndoe", "gitlab:johndoe"}
    for account in accounts:
        assert account.attrs["platform"] in ("github", "gitlab")
        assert account.attrs["verified"] is False
        assert account.attrs["url"]

    edges = [e for e in ws.edges() if e.kind == models.E_HAS_ACCOUNT]
    assert len(edges) == 2
    assert all(e.evidence and "single signal" in e.evidence for e in edges)

    # provenance complete on every artifact
    for art in ws.artifacts():
        assert art.url and art.query and art.source
        assert art.likelihood in models.LIKELIHOOD
        assert art.reliability in models.RELIABILITY_GRADES

    # found profiles are tagged unverified with single-signal likelihood
    github_account = ws.get_entity(models.K_ACCOUNT, "github:johndoe")
    unverified = [a for a in ws.artifacts(github_account.id)
                  if "unverified" in a.tags]
    assert len(unverified) == 1
    assert unverified[0].likelihood == "likely"


def test_absent_and_blocked_platforms_not_promoted(ws, platform_http):
    with username_mod.UsernameCollector(ws, args="enum johndoe") as c:
        c.collect("johndoe")

    keys = {a.key for a in ws.entities(models.K_ACCOUNT)}
    assert "reddit:johndoe" not in keys      # 404: absent
    assert "keybase:johndoe" not in keys     # 403: anti-bot, inconclusive

    user = ws.get_entity(models.K_USERNAME, "johndoe")
    # 404 records an "absent" artifact on the username entity
    absent = [a for a in ws.artifacts(user.id) if "absent" in a.tags]
    assert len(absent) >= 1
    assert all(a.likelihood == "very-unlikely" for a in absent)

    # 403 records an inconclusive artifact, never an account
    inconclusive = [a for a in ws.artifacts(user.id)
                    if "inconclusive" in a.tags]
    assert len(inconclusive) == 1
    assert inconclusive[0].source == "keybase"
    assert "anti-bot" in inconclusive[0].raw["note"]


def test_verify_pass_marks_confirmed_accounts(ws, platform_http):
    with username_mod.UsernameCollector(ws, args="enum johndoe --verify") as c:
        c.collect("johndoe", verify=True)

    github_account = ws.get_entity(models.K_ACCOUNT, "github:johndoe")
    assert github_account.attrs["verified"] is True
    assert github_account.confidence == "medium"

    # a second artifact from the verification pass exists
    verified = [a for a in ws.artifacts(github_account.id)
                if "verified" in a.tags]
    assert len(verified) == 1
    assert verified[0].likelihood == "very-likely"

    # the edge got upgraded evidence
    edges = [e for e in ws.edges() if e.kind == models.E_HAS_ACCOUNT]
    assert all(e.confidence == "medium" for e in edges)


def test_platform_filter_limits_requests(ws, monkeypatch):
    requested = []

    def responder(url):
        requested.append(url)
        return 404, b""

    _fake_http(monkeypatch, responder)
    with username_mod.UsernameCollector(ws, args="enum johndoe") as c:
        c.collect("johndoe", platforms_filter=["github"])
    assert requested == ["https://github.com/johndoe"]
    assert ws.entities(models.K_ACCOUNT) == []
    user = ws.get_entity(models.K_USERNAME, "johndoe")
    assert any("absent" in a.tags for a in ws.artifacts(user.id))


def test_unexpected_status_recorded_as_inconclusive(ws, monkeypatch):
    _fake_http(monkeypatch, lambda url: (500, b""))
    with username_mod.UsernameCollector(ws, args="enum johndoe") as c:
        c.collect("johndoe")
    assert ws.entities(models.K_ACCOUNT) == []
    user = ws.get_entity(models.K_USERNAME, "johndoe")
    inconclusive = [a for a in ws.artifacts(user.id)
                    if "inconclusive" in a.tags]
    assert inconclusive and all(a.raw["status"] == 500 for a in inconclusive)


def test_cli_username_enum(ws, platform_http):
    result = CliRunner().invoke(main, ["username", "enum", "johndoe", "--delay", "0"])
    assert result.exit_code == 0, result.output
    assert "2 platform profiles" in result.output


def test_cli_username_enum_verify(ws, platform_http):
    result = CliRunner().invoke(
        main, ["username", "enum", "johndoe", "--verify", "--delay", "0"])
    assert result.exit_code == 0, result.output
    assert "verification pass" in result.output


def test_cli_username_enum_platform_filter(ws, platform_http):
    result = CliRunner().invoke(
        main, ["username", "enum", "johndoe", "--platform", "github", "--delay", "0"])
    assert result.exit_code == 0, result.output
    assert "1 platform profiles" in result.output


def test_cli_username_enum_delay_option(ws, platform_http):
    result = CliRunner().invoke(
        main, ["username", "enum", "johndoe", "--delay", "0"])
    assert result.exit_code == 0, result.output
    assert "checked" in result.output
