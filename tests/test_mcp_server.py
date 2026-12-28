"""MCP server tests: handlers called directly, offline, no server process.

Covers the MCP server design rules server-side: audit rows with initiator='ai',
requires_confirmation gates, key scrubbing, and the passive-3 rejection.
"""

from __future__ import annotations

import json

import pytest

from osinthound import mcp_server, models
from osinthound.collect import base


def ai_runs(ws: object) -> list[dict]:
    rows = ws.conn.execute(
        "SELECT collector, args, initiator FROM runs WHERE initiator='ai'")
    return [dict(r) for r in rows]


def seeded_entity(ws):
    return ws.upsert_entity(models.K_DOMAIN, "example.com", "example.com")


def seeded_artifact(ws, entity, source="crt.sh", tags=None):
    return ws.add_artifact(
        entity.id, source=source, url=f"https://{source}/?q=example.com",
        query="example.com", tags=tags or ["cert"],
        raw={"names": ["example.com"]})


# -- audit trail --------------------------------------------------------------

def test_every_tool_call_records_ai_run(ws):
    seeded_entity(ws)
    before = ws.stats()["runs"]
    mcp_server.tool_workspace_status(ws)
    mcp_server.tool_search_artifacts(ws)
    rows = ai_runs(ws)
    assert len(rows) == before + 2
    assert {r["collector"] for r in rows} >= {
        "mcp.workspace_status", "mcp.search_artifacts"}
    assert ws.stats()["runs"] == before + 2


def test_failed_tool_call_records_unfinished_run(ws, monkeypatch):
    def boom():
        raise RuntimeError("offline")
    monkeypatch.setattr(mcp_server, "tool_search_artifacts", boom, raising=False)
    result = mcp_server._audited(ws, "search_artifacts", {}, boom)
    assert result["status"] == "error"
    rows = ws.conn.execute(
        "SELECT ok FROM runs WHERE collector='mcp.search_artifacts'")
    assert all(r["ok"] == 0 for r in rows)


# -- key hygiene --------------------------------------------------------------

def test_workspace_status_masks_keys_and_scrubs_results(ws, monkeypatch):
    monkeypatch.setenv("OSINTHOUND_VIRUSTOTAL_API_KEY", "supersecretkey123")
    result = mcp_server.tool_workspace_status(ws)
    serialized = json.dumps(result)
    assert "supersecretkey123" not in serialized
    assert "supe****" in serialized
    assert result["sources"]["virustotal"]["key"] == "supe****"


def test_keys_never_appear_in_any_serialized_result(ws, monkeypatch):
    monkeypatch.setenv("OSINTHOUND_SHODAN_API_KEY", "hunter2hunter2")
    entity = seeded_entity(ws)
    seeded_artifact(ws, entity)
    ws.add_edge(entity.id, entity.id, models.E_CROSS_REFERENCE,
                evidence="self corroboration test")
    results = [
        mcp_server.tool_workspace_status(ws),
        mcp_server.tool_search_artifacts(ws),
        mcp_server.tool_graph_query(ws),
        mcp_server.tool_graph_query(ws, entity_key="example.com"),
        mcp_server.tool_enrich(ws, "example.com", "shodan"),
        mcp_server.tool_promote_entities(ws, [entity.id], "test"),
        mcp_server.tool_export_bloodhound(ws, "payload.json"),
    ]
    for result in results:
        assert "hunter2hunter2" not in json.dumps(result)


# -- collect guardrails -------------------------------------------------------

def test_collect_rejects_passive_level_3(ws, monkeypatch):
    class Prober(base.Collector):
        name = "prober"
        passive_level = 3

        def collect(self, target, **kwargs):  # pragma: no cover
            return []

    monkeypatch.setattr(mcp_server, "_load_collector", lambda module: Prober)
    result = mcp_server.tool_collect(ws, "prober", "example.com")
    assert result["status"] == "error"
    assert "CLI-only" in result["error"]
    assert "--active" in result["error"]
    # nothing was collected and the workspace entity store is untouched
    assert ws.stats()["entities"] == 0


def test_collect_rejects_known_level_3_module_without_import(ws):
    result = mcp_server.tool_collect(ws, "activeprobe", "example.com")
    assert result["status"] == "error"
    assert "CLI-only" in result["error"]


def test_collect_missing_module_is_an_error(ws):
    result = mcp_server.tool_collect(ws, "no_such_module", "example.com")
    assert result["status"] == "error"
    assert "not implemented" in result["error"]


def test_collect_runs_passive_collector_with_ai_initiator(ws, monkeypatch):
    class FakePassive(base.Collector):
        name = "fakepassive"
        passive_level = 1

        def collect(self, target, **kwargs):
            entity = self.ws.upsert_entity(models.K_DOMAIN, target, target)
            self.artifact(entity.id, "fakesrc",
                          f"https://fakesrc/{target}", query=target)
            return [f"collected {target}"]

    monkeypatch.setattr(mcp_server, "_load_collector",
                        lambda module: FakePassive)
    result = mcp_server.tool_collect(ws, "fakepassive", "example.com")
    assert result["status"] == "ok"
    assert result["summary"] == ["collected example.com"]
    collectors = {r["collector"] for r in ai_runs(ws)}
    assert "mcp.collect" in collectors
    assert "fakepassive" in collectors


# -- requires_confirmation gates ----------------------------------------------

def test_promote_returns_requires_confirmation_without_mutation(ws):
    entity = seeded_entity(ws)
    seeded_artifact(ws, entity)
    before = ws.stats()
    result = mcp_server.tool_promote_entities(ws, [entity.id],
                                              "multi-source corroboration")
    assert result["status"] == "requires_confirmation"
    assert f"--ids {entity.id}" in result["command"]
    assert "--reason" in result["command"]
    assert "osinthound graph promote" in result["command"]
    # only the audit run row changed; entities, edges, artifacts untouched
    after = ws.stats()
    assert after["entities"] == before["entities"]
    assert after["edges"] == before["edges"]
    assert after["artifacts"] == before["artifacts"]
    assert after["runs"] == before["runs"] + 1
    assert ws.get_entity(models.K_DOMAIN, "example.com").confidence == "low"


def test_promote_validates_ids_and_reason(ws):
    assert mcp_server.tool_promote_entities(ws, [999], "why")["status"] == "error"
    entity = seeded_entity(ws)
    assert mcp_server.tool_promote_entities(ws, [], "why")["status"] == "error"
    assert mcp_server.tool_promote_entities(
        ws, [entity.id], "  ")["status"] == "error"


def test_export_returns_requires_confirmation_without_writing(ws, tmp_path):
    out = tmp_path / "payload.json"
    result = mcp_server.tool_export_bloodhound(ws, str(out))
    assert result["status"] == "requires_confirmation"
    assert "osinthound bloodhound export -o" in result["command"]
    assert not out.exists()


def test_empty_export_path_is_an_error(ws):
    assert mcp_server.tool_export_bloodhound(ws, "")["status"] == "error"


# -- search and graph ---------------------------------------------------------

def test_search_artifacts_filters(ws):
    entity = seeded_entity(ws)
    seeded_artifact(ws, entity, source="crt.sh", tags=["cert"])
    ws.add_artifact(entity.id, source="rdap", url="https://rdap/x",
                    query="example.com", tags=["whois"])
    assert mcp_server.tool_search_artifacts(ws, source="crt.sh")["count"] == 1
    assert mcp_server.tool_search_artifacts(ws, tag="whois")["count"] == 1
    text = mcp_server.tool_search_artifacts(ws, text="rdap")
    assert text["count"] == 1
    assert text["artifacts"][0]["source"] == "rdap"
    assert mcp_server.tool_search_artifacts(ws)["count"] == 2


def test_graph_query_neighbors_and_summary(ws):
    domain = seeded_entity(ws)
    ip = ws.upsert_entity(models.K_IP, "1.2.3.4", "1.2.3.4")
    ws.add_edge(domain.id, ip.id, models.E_RESOLVES_TO,
                evidence="DNS A record", confidence="medium")
    by_entity = mcp_server.tool_graph_query(ws, entity_key="example.com")
    assert by_entity["entity"]["key"] == "example.com"
    assert by_entity["neighbors"][0]["entity"]["key"] == "1.2.3.4"
    assert by_entity["neighbors"][0]["edge"]["confidence"] == "medium"
    assert by_entity["neighbors"][0]["edge"]["kind"] == models.E_RESOLVES_TO
    summary = mcp_server.tool_graph_query(ws)
    assert summary["summary"]["entities_by_kind"][models.K_DOMAIN] == 1
    assert summary["summary"]["edges_by_kind"][models.E_RESOLVES_TO] == 1
    missing = mcp_server.tool_graph_query(ws, entity_key="nope")
    assert missing["status"] == "error"


# -- enrich -------------------------------------------------------------------

def test_enrich_unwired_source_is_an_error(ws):
    seeded_entity(ws)
    result = mcp_server.tool_enrich(ws, "example.com", "shodan")
    assert result["status"] == "error"
    assert "no enricher is wired" in result["error"]
    assert "hibp" in result["error"] and "virustotal" in result["error"]


def test_enrich_hibp_records_breaches_confirm_only(ws, monkeypatch):
    from osinthound import config as cfg
    from osinthound import enrich as enrich_mod
    email = ws.upsert_entity(models.K_EMAIL, "d.reyes@acmerobotics.example",
                             "d.reyes@acmerobotics.example")
    monkeypatch.setattr(cfg, "api_key", lambda source: "test-key")
    monkeypatch.setattr(
        enrich_mod, "_http_json", lambda url, headers=None: (200, [
            {"Name": "CollectionOne2021", "BreachDate": "2021-06-14",
             "DataClasses": ["Email addresses", "Passwords"],
             "Password": "should-not-be-stored"}]))
    result = mcp_server.tool_enrich(
        ws, "d.reyes@acmerobotics.example", "hibp")
    assert result["status"] == "ok"
    assert result["breaches_found"] == 1
    breach = ws.get_entity(models.K_BREACH, "collectionone2021")
    assert breach is not None
    edges = [e for e in ws.edges() if e.kind == models.E_BREACHED_IN]
    assert edges and edges[0].src_id == email.id
    # the projection drops fields outside the allowlist (Password included)
    artifacts = ws.artifacts(email.id)
    assert artifacts and all("Password" not in a.raw for a in artifacts)


def test_enrich_hibp_needs_an_email_entity(ws):
    seeded_entity(ws)
    result = mcp_server.tool_enrich(ws, "example.com", "hibp")
    assert result["status"] == "error"
    assert "OS_Email" in result["error"]


def test_enrich_hibp_without_key_degrades(ws, monkeypatch):
    from osinthound import config as cfg
    from osinthound import enrich as enrich_mod
    ws.upsert_entity(models.K_EMAIL, "a@example.com", "a@example.com")
    monkeypatch.setattr(cfg, "api_key", lambda source: None)
    result = mcp_server.tool_enrich(ws, "a@example.com", "hibp")
    assert result["status"] == "source_unavailable"
    assert "no HIBP API key" in result["message"]
    # the skip is on the record as a collection-error artifact
    assert any(a.raw.get("error_type") == "collection_error"
               for a in ws.artifacts())


def test_enrich_virustotal_maps_resolutions_and_subdomains(ws, monkeypatch):
    from osinthound import config as cfg
    from osinthound import enrich as enrich_mod
    dom = seeded_entity(ws)
    monkeypatch.setattr(cfg, "api_key", lambda source: "test-key")

    def fake_http_json(url, headers=None):
        if "resolutions" in url:
            return 200, {"data": [
                {"attributes": {"ip_address": "93.184.216.34",
                                "date": 1700000000}}]}
        return 200, {"data": [{"id": "dev.example.com"},
                              {"id": "unrelated.example.org"}]}

    monkeypatch.setattr(enrich_mod, "_http_json", fake_http_json)
    result = mcp_server.tool_enrich(ws, "example.com", "virustotal")
    assert result["status"] == "ok"
    assert result["resolutions"] == 1
    assert result["subdomains"] == 1  # unrelated.example.org is filtered out
    ip = ws.get_entity(models.K_IP, "93.184.216.34")
    assert ip is not None
    sub = ws.get_entity(models.K_SUBDOMAIN, "dev.example.com")
    assert sub is not None
    resolve_edges = [e for e in ws.edges() if e.kind == models.E_RESOLVES_TO]
    assert resolve_edges and resolve_edges[0].src_id == dom.id


def test_enrich_virustotal_needs_a_domain_entity(ws):
    ws.upsert_entity(models.K_EMAIL, "a@example.com", "a@example.com")
    result = mcp_server.tool_enrich(ws, "a@example.com", "virustotal")
    assert result["status"] == "error"
    assert "OS_Domain" in result["error"]


def test_enrich_rejects_unknown_source_and_missing_entity(ws):
    seeded_entity(ws)
    assert mcp_server.tool_enrich(
        ws, "example.com", "not-a-source")["status"] == "error"
    assert mcp_server.tool_enrich(
        ws, "ghost.example", "virustotal")["status"] == "error"


# -- report -------------------------------------------------------------------

def test_build_report_writes_markdown(ws, tmp_path):
    entity = seeded_entity(ws)
    seeded_artifact(ws, entity)
    out = tmp_path / "report.md"
    result = mcp_server.tool_build_report(ws, str(out))
    assert result["status"] == "ok"
    assert result["rendered_by"] == "osinthound.report"
    body = out.read_text(encoding="utf-8")
    assert "example.com" in body


def test_build_report_without_path_is_an_error(ws):
    assert mcp_server.tool_build_report(ws, "")["status"] == "error"


# -- prompts ------------------------------------------------------------------

def test_prompts_are_plain_ascii_without_em_dashes():
    for text in (mcp_server.recon_playbook_text(),
                 mcp_server.person_profile_text()):
        assert "\u2014" not in text
        assert text.strip()


# -- CLI wiring ---------------------------------------------------------------

def test_mcp_group_is_registered_on_the_cli():
    from click.testing import CliRunner
    from osinthound.cli import main
    result = CliRunner().invoke(main, ["mcp", "--help"])
    assert result.exit_code == 0, result.output


# -- optional end-to-end over the in-memory transport -------------------------

def test_in_memory_client_roundtrip(ws):
    pytest.importorskip("mcp")
    import anyio
    from mcp.client.client import Client

    # build_server opens one Workspace connection per tool call, so the
    # SDK's worker threads never share a sqlite connection
    server = mcp_server.build_server(ws)

    async def main():
        async with Client(server) as client:
            listed = await client.list_tools()
            tool_names = {t.name for t in listed.tools}
            prompts = await client.list_prompts()
            prompt_names = {p.name for p in prompts.prompts}
            call = await client.call_tool("workspace_status", {})
        return tool_names, prompt_names, call

    tool_names, prompt_names, call = anyio.run(main)
    assert {"workspace_status", "collect", "search_artifacts", "graph_query",
            "enrich", "promote_entities", "export_bloodhound",
            "build_report"} <= tool_names
    assert {"recon-playbook", "person-profile"} <= prompt_names
    assert call.is_error is False
    payload = "".join(
        block.text for block in call.content if getattr(block, "text", None))
    assert "workspace" in payload
    # the end-to-end call also left its audit row
    assert any(r["collector"] == "mcp.workspace_status" for r in ai_runs(ws))
