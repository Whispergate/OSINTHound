"""Workspace invariant tests: the provenance rules are enforced by the store."""

from __future__ import annotations

import pytest

from osinthound import models
from osinthound.workspace import Workspace, WorkspaceError


def test_init_requires_authorization_flag_then_records(ws_root):
    Workspace.init("auth", root=ws_root, authorized_note="test case")
    with pytest.raises(WorkspaceError):
        Workspace.init("auth", root=ws_root)  # duplicate


def test_entity_dedupe_on_kind_and_key(ws):
    first = ws.upsert_entity(models.K_DOMAIN, "Example.COM", "example.com")
    again = ws.upsert_entity(models.K_DOMAIN, "example.com", "example.com")
    assert first.id == again.id
    assert first.key == "example.com"
    assert len(ws.entities(models.K_DOMAIN)) == 1


def test_artifact_requires_full_provenance(ws):
    entity = ws.upsert_entity(models.K_DOMAIN, "example.com", "example.com")
    with pytest.raises(WorkspaceError):
        ws.add_artifact(entity.id, source="crt.sh", url="", query="q=x")
    with pytest.raises(WorkspaceError):
        ws.add_artifact(entity.id, source="crt.sh", url="https://crt.sh", query="")
    # valid artifact round-trips with a hash
    art = ws.add_artifact(entity.id, source="crt.sh", url="https://crt.sh?q=x",
                          query="q=x", raw={"n": 1})
    loaded = ws.artifacts(entity.id)[0]
    assert loaded.source == "crt.sh" and loaded.raw == {"n": 1}


def test_edge_requires_evidence(ws):
    a = ws.upsert_entity(models.K_DOMAIN, "a.example.com", "a.example.com")
    b = ws.upsert_entity(models.K_IP, "1.2.3.4", "1.2.3.4")
    with pytest.raises(WorkspaceError):
        ws.add_edge(a.id, b.id, models.E_RESOLVES_TO, evidence="")
    edge = ws.add_edge(a.id, b.id, models.E_RESOLVES_TO,
                       evidence="DNS A record, resolver 1.1.1.1")
    assert edge.evidence.startswith("DNS")


def test_run_recording(ws):
    run_id = ws.record_run("domain.recon", "recon example.com")
    ws.finish_run(run_id, ok=True)
    stats = ws.stats()
    assert stats["runs"] == 1


def test_likelihood_vocabulary_enforced(ws):
    entity = ws.upsert_entity(models.K_EMAIL, "a@x.com", "a@x.com")
    with pytest.raises(ValueError):
        ws.add_artifact(entity.id, source="s", url="https://s", query="q",
                        likelihood="maybe")


def test_passive_level_ceiling(ws, monkeypatch):
    from osinthound.collect import base

    class High(base.Collector):
        name = "prober"
        passive_level = 3

        def collect(self, target, **kwargs):  # pragma: no cover
            return []

    with pytest.raises(base.PassiveLevelError):
        High(ws)
