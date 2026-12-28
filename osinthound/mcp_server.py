"""MCP server: AI-assisted investigation with server-side guardrails.

Exposes the workspace to MCP clients over stdio (default) or streamable
HTTP on 127.0.0.1:9876. The tool surface:

- every tool call writes a runs row with initiator='ai', so the report can
  distinguish AI collection from human collection
- no tool returns API key or credential material; every result is scrubbed
  against the configured secrets before it leaves the server
- passive levels 1-2 only; active probing stays a deliberate CLI action
- the two sensitive operations (entity promotion, BloodHound export) never
  mutate from a tool call; they return a requires_confirmation result that
  carries the exact CLI command for the operator to run

The ``mcp`` click group is registered lazily by cli.py. The module imports
without the optional ``mcp`` extra installed; invoking the server then
reports the missing dependency instead of crashing the CLI.
"""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import pathlib
import re
from typing import Any, Callable

import click

try:  # optional extra: pip install osinthound[mcp]
    from mcp.server.mcpserver import MCPServer

    HAS_MCP = True
except ImportError:  # pragma: no cover - exercised only without the extra
    MCPServer = None  # type: ignore[assignment]
    HAS_MCP = False

from osinthound.graph import neighbors
from osinthound.workspace import Workspace, WorkspaceError

SERVER_NAME = "osinthound"
MCP_HTTP_HOST = "127.0.0.1"
MCP_HTTP_PORT = 9876
MAX_LIST = 200

# Fallback passive level per collector module name. A module that is not
# importable yet is still rejected if it would be active collection, and an
# importable module always gets its level from the Collector class itself.
COLLECTOR_LEVELS: dict[str, int] = {
    "domain": 2, "infra": 2, "email": 2, "username": 2,
    "person": 1, "social": 2, "business": 1, "leak": 0, "crypto": 1,
}

# Enrichment sources supported through this tool.
KNOWN_SOURCES = {"hibp-free-tier"}

SERVER_INSTRUCTIONS = (
    "OSINTHound investigation tools over a provenance-tracked workspace. "
    "Rules enforced server-side: every call is audited with initiator='ai', "
    "results never contain API keys, passive collection is capped at level 2, "
    "entity promotion and BloodHound export return requires_confirmation "
    "with the exact CLI command for the operator to run."
)


# ---------------------------------------------------------------------------
# guardrail plumbing
# ---------------------------------------------------------------------------

def _configured_secrets() -> list[str]:
    """Live secret values from env and config, for result scrubbing only."""
    from osinthound import config as cfg
    out: list[str] = []
    for source in cfg.API_SOURCES:
        try:
            creds = cfg.credentials(source)
        except KeyError:  # pragma: no cover - API_SOURCES is fixed
            continue
        out.extend(v for v in creds.values() if v and len(v) >= 6)
    return out


def _scrub(value: Any, secrets: list[str]) -> Any:
    """Replace any configured secret substring with its masked form."""
    if not secrets:
        return value
    if isinstance(value, str):
        from osinthound import config as cfg
        for secret in secrets:
            if secret in value:
                value = value.replace(secret, cfg.mask(secret))
        return value
    if isinstance(value, dict):
        return {k: _scrub(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v, secrets) for v in value]
    return value


def _audited(ws: Workspace, tool: str, args: dict[str, Any],
             fn: Callable[..., Any], with_run_id: bool = False) -> dict[str, Any]:
    """Run a tool body inside a runs row with initiator='ai'.

    with_run_id passes the audit run's id to fn so the tool's artifacts land
    on the same row.
    """
    args_str = json.dumps(args, sort_keys=True, default=str)
    run_id = ws.record_run(f"mcp.{tool}", args_str, initiator="ai")
    try:
        result = fn(run_id) if with_run_id else fn()
    except Exception as exc:  # a failed tool call is still on the record
        ws.finish_run(run_id, ok=False)
        return {"status": "error",
                "error": f"{type(exc).__name__}: {exc}"}
    ws.finish_run(run_id, ok=True)
    return _scrub(result, _configured_secrets())


def _load_collector(module: str):
    """Return the Collector subclass of osinthound.collect.<module>, or None."""
    from osinthound.collect.base import Collector
    try:
        mod = importlib.import_module(f"osinthound.collect.{module}")
    except ImportError:
        return None
    for value in vars(mod).values():
        if (isinstance(value, type) and issubclass(value, Collector)
                and value is not Collector):
            return value
    return None


def _entity_dict(entity) -> dict[str, Any]:
    return {
        "id": entity.id, "kind": entity.kind, "key": entity.key,
        "display": entity.display, "confidence": entity.confidence,
        "attrs": entity.attrs,
    }


def _artifact_dict(artifact) -> dict[str, Any]:
    return {
        "id": artifact.id, "entity_id": artifact.entity_id,
        "source": artifact.source, "url": artifact.url,
        "query": artifact.query, "retrieved_at": artifact.retrieved_at,
        "content_hash": artifact.content_hash,
        "likelihood": artifact.likelihood,
        "reliability": artifact.reliability,
        "tags": artifact.tags,
    }


def _find_entity(ws: Workspace, entity_key: str):
    wanted = entity_key.strip().lower()
    for entity in ws.entities():
        if entity.key.lower() == wanted or entity.display.lower() == wanted:
            return entity
    return None


# ---------------------------------------------------------------------------
# tool implementations (called directly by tests; wrapped for MCP below)
# ---------------------------------------------------------------------------

def tool_workspace_status(ws: Workspace) -> dict[str, Any]:
    """Workspace path, counts, configured sources with masked keys, budgets."""

    def run() -> dict[str, Any]:
        from osinthound import config as cfg
        sources: dict[str, Any] = {}
        for name in cfg.API_SOURCES:
            sources[name] = {
                "key": cfg.mask(cfg.api_key(name)),
                "budget": cfg.limit_for(name),
            }
        return {
            "status": "ok",
            "workspace": str(ws.path),
            "stats": ws.stats(),
            "max_passive_level": cfg.max_passive_level(),
            "sources": sources,
        }

    return _audited(ws, "workspace_status", {}, run)


def tool_collect(ws: Workspace, module: str, target: str) -> dict[str, Any]:
    """Run a passive collector (levels 1-2 only) with initiator='ai'."""

    def run() -> dict[str, Any]:
        if not re.fullmatch(r"[a-z][a-z0-9_]*", module or ""):
            return {"status": "error",
                    "error": f"invalid collector module name: {module!r}"}
        if COLLECTOR_LEVELS.get(module, 0) >= 3:
            return _active_rejection(module)
        collector_cls = _load_collector(module)
        if collector_cls is None:
            return {
                "status": "error",
                "error": (
                    f"collector module '{module}' is not implemented. "
                    f"Implemented collectors: "
                    f"{', '.join(sorted(COLLECTOR_LEVELS))}. Active collection "
                    "is CLI-only regardless of module."),
            }
        if collector_cls.passive_level >= 3:
            return _active_rejection(module)
        # collectors print rich tables to stdout; on the stdio transport that
        # is the JSON-RPC channel, so capture everything they emit and return
        # it as tool result content instead
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), \
                contextlib.redirect_stderr(buffer):
            with collector_cls(ws, initiator="ai",
                               args=f"collect {module} {target}") as collector:
                lines = collector.collect(target)
        return {
            "status": "ok",
            "module": module,
            "target": target,
            "passive_level": collector_cls.passive_level,
            "summary": [str(line) for line in lines],
        }

    return _audited(ws, "collect",
                    {"module": module, "target": target}, run)


def _active_rejection(module: str) -> dict[str, Any]:
    """The passive-3 rejection message; identical for every caller."""
    return {
        "status": "error",
        "error": (
            f"collector '{module}' performs active collection (passive "
            "level 3). Active collection is CLI-only: the operator must run "
            "it explicitly with the --active flag. MCP tools may run "
            "passive levels 1-2 only."),
    }


def tool_search_artifacts(ws: Workspace, source: str | None = None,
                          tag: str | None = None, text: str | None = None,
                          limit: int = 50) -> dict[str, Any]:
    """Query the artifact store by source, tag, and free text."""

    def run() -> dict[str, Any]:
        cap = max(1, min(int(limit or 50), MAX_LIST))
        needle = (text or "").lower()
        out_rows = []
        for artifact in ws.artifacts():
            if source and artifact.source != source:
                continue
            if tag and tag not in artifact.tags:
                continue
            if needle and needle not in json.dumps(
                    {k: v for k, v in _artifact_dict(artifact).items()
                     if k != "raw"}, default=str).lower() + json.dumps(
                    artifact.raw, default=str).lower():
                continue
            out_rows.append(_artifact_dict(artifact))
            if len(out_rows) >= cap:
                break
        return {"status": "ok", "count": len(out_rows), "artifacts": out_rows}

    return _audited(ws, "search_artifacts",
                    {"source": source, "tag": tag, "text": text,
                     "limit": limit}, run)


def tool_graph_query(ws: Workspace, entity_key: str | None = None,
                     kind: str | None = None) -> dict[str, Any]:
    """Graph summary, or neighbors of one entity, with confidence fields."""

    def run() -> dict[str, Any]:
        if entity_key:
            entity = _find_entity(ws, entity_key)
            if entity is None:
                return {"status": "error",
                        "error": f"entity not found: {entity_key}"}
            adjacent = []
            for neighbor, edge in neighbors(
                    ws, entity.id, [kind] if kind else None):
                adjacent.append({
                    "entity": _entity_dict(neighbor),
                    "edge": {
                        "kind": edge["kind"],
                        "confidence": edge["confidence"],
                        "evidence": edge["evidence"],
                        "likelihood": edge["likelihood"],
                    },
                })
            return {"status": "ok", "entity": _entity_dict(entity),
                    "neighbors": adjacent}
        entities = ws.entities(kind)
        by_kind: dict[str, int] = {}
        for entity in entities:
            by_kind[entity.kind] = by_kind.get(entity.kind, 0) + 1
        edges = ws.edges()
        by_edge_kind: dict[str, int] = {}
        for edge in edges:
            by_edge_kind[edge.kind] = by_edge_kind.get(edge.kind, 0) + 1
        return {
            "status": "ok",
            "summary": {
                "entity_count": len(entities),
                "edge_count": len(edges),
                "entities_by_kind": by_kind,
                "edges_by_kind": by_edge_kind,
            },
            "entities": [_entity_dict(e) for e in entities[:MAX_LIST]],
        }

    return _audited(ws, "graph_query",
                    {"entity_key": entity_key, "kind": kind}, run)


def tool_enrich(ws: Workspace, entity_key: str, source: str) -> dict[str, Any]:
    """API-backed enrichment, budget checked per source.

    Wired enrichers: hibp (confirm-only breach confirmation for OS_Email)
    and virustotal (passive DNS and subdomains for domains). Sources in
    API_SOURCES without an enricher return an error naming what is wired.
    """

    def run(run_id: int) -> dict[str, Any]:
        from osinthound import config as cfg
        from osinthound import enrich as enrich_mod
        if source not in cfg.API_SOURCES and source not in KNOWN_SOURCES:
            known = sorted(set(cfg.API_SOURCES) | KNOWN_SOURCES)
            return {
                "status": "error",
                "error": (f"unknown enrichment source: {source!r}. Known "
                          f"sources: {', '.join(known)}"),
            }
        entity = _find_entity(ws, entity_key)
        if entity is None:
            return {"status": "error", "error": f"entity not found: {entity_key}"}
        if source in ("hibp", "hibp-free-tier"):
            return enrich_mod.enrich_hibp(ws, entity, run_id)
        if source == "virustotal":
            return enrich_mod.enrich_virustotal(ws, entity, run_id)
        wired = sorted(set(cfg.API_SOURCES)
                       & {"hibp", "virustotal"} | KNOWN_SOURCES)
        return {
            "status": "error",
            "error": (f"no enricher is wired for '{source}'; wired "
                      f"sources: {', '.join(wired)}"),
        }

    return _audited(ws, "enrich",
                    {"entity_key": entity_key, "source": source}, run,
                    with_run_id=True)


def tool_promote_entities(ws: Workspace, entity_ids: list[int],
                          reason: str) -> dict[str, Any]:
    """Verification-pass promotion: requires_confirmation, never mutates."""

    def run() -> dict[str, Any]:
        ids: list[int] = []
        for raw in entity_ids:
            ids.append(int(str(raw).strip()))
        if not ids:
            return {"status": "error", "error": "entity_ids is empty"}
        if not reason or not reason.strip():
            return {"status": "error",
                    "error": "a promotion reason is required"}
        known = {e.id for e in ws.entities()}
        missing = [i for i in ids if i not in known]
        if missing:
            return {"status": "error",
                    "error": f"unknown entity ids: {missing}"}
        id_list = ",".join(str(i) for i in ids)
        return {
            "status": "requires_confirmation",
            "message": (
                "entity promotion changes the graph and is a human decision "
                "(the tool proposes, the analyst decides). Nothing was "
                "modified. The operator approves with the CLI command in "
                "'command', or promotes from the interactive console with "
                "'osinthound console'."),
            "command": (f"osinthound graph promote --ids {id_list} "
                        f"--reason \"{reason.strip()}\""),
            "entity_ids": ids,
            "reason": reason.strip(),
        }

    return _audited(ws, "promote_entities",
                    {"entity_ids": entity_ids, "reason": reason}, run)


def tool_export_bloodhound(ws: Workspace, out: str) -> dict[str, Any]:
    """OpenGraph payload build: requires_confirmation, writes nothing here."""

    def run() -> dict[str, Any]:
        target = (out or "").strip()
        if not target:
            return {"status": "error", "error": "an output path is required"}
        return {
            "status": "requires_confirmation",
            "message": (
                "the BloodHound payload contains entity and relationship "
                "data and is gated behind operator approval. Nothing was "
                "written. The operator runs the CLI command in 'command'."),
            "command": f"osinthound bloodhound export -o {target}",
            "out": target,
        }

    return _audited(ws, "export_bloodhound", {"out": out}, run)


def tool_build_report(ws: Workspace, out: str) -> dict[str, Any]:
    """Render the ICD 203 markdown report via osinthound.report."""

    def run() -> dict[str, Any]:
        target = (out or "").strip()
        if not target:
            return {"status": "error", "error": "an output path is required"}
        import pathlib
        from osinthound import report as report_mod
        rendered = report_mod.render(ws)
        markdown = rendered[0] if isinstance(rendered, tuple) else rendered
        path = pathlib.Path(target)
        path.write_text(markdown, encoding="utf-8")
        return {"status": "ok", "path": str(path),
                "rendered_by": "osinthound.report", "summary": ws.stats()}

    return _audited(ws, "build_report", {"out": out}, run)


# ---------------------------------------------------------------------------
# prompts (methodology as prompt resources)
# ---------------------------------------------------------------------------

def recon_playbook_text() -> str:
    """Domain recon methodology for MCP prompt consumers."""
    return (
        "Domain recon playbook\n"
        "\n"
        "1. Requirement first. State the analytic question and confirm the "
        "workspace has a recorded authorization note before collecting. "
        "State what would disconfirm a finding.\n"
        "2. Passive DNS and certificates. Start with crt.sh certificate "
        "transparency and passive DNS sources; both are passive level 1. "
        "Collect subdomains, resolutions, and certificate SAN entries.\n"
        "3. Artifact discipline. Every finding needs source, URL, query, "
        "and retrieval timestamp. Record likelihood and source reliability "
        "with each artifact; defaults are conservative.\n"
        "4. Enrichment. Add API-backed sources (VirusTotal, SecurityTrails) "
        "only within their request budgets; a missing key means skip and "
        "record the gap, never improvise.\n"
        "5. Verification gate. Enumeration produces candidates, not facts. "
        "Only corroboration from independent sources promotes a candidate "
        "to a graph entity, and promotion runs through the human approval "
        "gate, never directly from an AI tool call.\n"
        "6. Report honestly. State coverage gaps and unverified rows. "
        "Active probing (passive level 3) is out of scope for AI tools."
    )


def person_profile_text() -> str:
    """Person profile methodology for MCP prompt consumers."""
    return (
        "Person profile playbook\n"
        "\n"
        "1. Requirement and authorization. Define who is being profiled and "
        "why, confirm the case note, and record the requirement in the "
        "workspace before collection.\n"
        "2. Anchors. Start from identifiers the person published themselves: "
        "usernames, email addresses, phone numbers, employer. Each anchor "
        "becomes an entity with a source artifact.\n"
        "3. Username and account pivots. Enumerate platform profiles "
        "passively (level 1-2). Unverified profiles stay artifacts with a "
        "low likelihood until multi-signal corroboration (avatar, bio, "
        "activity window) supports promotion.\n"
        "4. Breach exposure is confirm-only. Record breach name, date, and "
        "affected email via k-anonymity lookups. Never store credentials "
        "and never attempt logins.\n"
        "5. Broker data discipline. People-search brokers are recorded with "
        "broker name and retrieval date, rate limited, and treated as "
        "unverified until corroborated.\n"
        "6. Verification gate. Identity merges require the operator's "
        "explicit approval through the CLI; the AI proposes, the analyst "
        "decides. Third-party personal names are minimized on export."
    )


# ---------------------------------------------------------------------------
# MCP server assembly and CLI
# ---------------------------------------------------------------------------

class WorkspaceHandle:
    """Opens one Workspace connection per tool call.

    The MCP SDK runs tool handlers in worker threads, and a sqlite
    connection is pinned to its creating thread; a shared Workspace from
    the main thread would fail on every call. Each call opens a fresh
    connection against the same database file and closes it after.
    """

    def __init__(self, ws: "Workspace | str | pathlib.Path"):
        self.path = pathlib.Path(ws.path) if isinstance(ws, Workspace) \
            else pathlib.Path(ws)

    @contextlib.contextmanager
    def session(self):
        ws = Workspace(self.path)
        try:
            yield ws
        finally:
            ws.close()


def build_server(ws: "Workspace | str | pathlib.Path") -> "MCPServer":
    """Assemble the MCPServer with the full tool surface and prompts."""
    if not HAS_MCP:
        raise RuntimeError("the mcp extra is not installed")
    handle = WorkspaceHandle(ws)
    server = MCPServer(name=SERVER_NAME, instructions=SERVER_INSTRUCTIONS)

    @server.tool(name="workspace_status",
                 description="Workspace path, counts, configured sources "
                             "(masked keys), and per-source budgets.")
    def workspace_status() -> dict:
        """Workspace path, counts, configured sources, budgets."""
        with handle.session() as session_ws:
            return tool_workspace_status(session_ws)

    @server.tool(name="collect",
                 description="Run a passive collector (levels 1-2 only) "
                             "against a target. Active collection is "
                             "CLI-only.")
    def collect(module: str, target: str) -> dict:
        """Run a passive collector on a target."""
        with handle.session() as session_ws:
            return tool_collect(session_ws, module, target)

    @server.tool(name="search_artifacts",
                 description="Query the artifact store by source, tag, and "
                             "free text. Returns provenance fields only.")
    def search_artifacts(source: str | None = None, tag: str | None = None,
                         text: str | None = None, limit: int = 50) -> dict:
        """Query the artifact store."""
        with handle.session() as session_ws:
            return tool_search_artifacts(session_ws, source, tag, text, limit)

    @server.tool(name="graph_query",
                 description="Graph summary, or neighbors of one entity, "
                             "with confidence and likelihood fields.")
    def graph_query(entity_key: str | None = None,
                    kind: str | None = None) -> dict:
        """Query the built graph."""
        with handle.session() as session_ws:
            return tool_graph_query(session_ws, entity_key, kind)

    @server.tool(name="enrich",
                 description="API-backed enrichment hook for an existing "
                             "entity, within the per-source budget.")
    def enrich(entity_key: str, source: str) -> dict:
        """Enrich an existing entity from an API source."""
        with handle.session() as session_ws:
            return tool_enrich(session_ws, entity_key, source)

    @server.tool(name="promote_entities",
                 description="Propose verification-pass promotion of "
                             "entities. Returns requires_confirmation with "
                             "the CLI approval command; never mutates.")
    def promote_entities(entity_ids: list[int], reason: str) -> dict:
        """Propose entity promotion for operator approval."""
        with handle.session() as session_ws:
            return tool_promote_entities(session_ws, entity_ids, reason)

    @server.tool(name="export_bloodhound",
                 description="Propose a BloodHound OpenGraph export. Returns "
                             "requires_confirmation with the CLI command; "
                             "writes nothing itself.")
    def export_bloodhound(out: str) -> dict:
        """Propose a BloodHound export for operator approval."""
        with handle.session() as session_ws:
            return tool_export_bloodhound(session_ws, out)

    @server.tool(name="build_report",
                 description="Render the workspace into a markdown report "
                             "at the given path.")
    def build_report(out: str) -> dict:
        """Build the markdown report."""
        with handle.session() as session_ws:
            return tool_build_report(session_ws, out)

    @server.prompt(name="recon-playbook",
                   description="Domain recon methodology: requirement first, "
                               "passive DNS and crt.sh, artifact discipline, "
                               "enrichment, verification gate.")
    def recon_playbook() -> str:
        """Domain recon playbook."""
        return recon_playbook_text()

    @server.prompt(name="person-profile",
                   description="Person profile methodology: anchors, "
                               "username pivots, confirm-only breach "
                               "handling, broker discipline, verification "
                               "gate.")
    def person_profile() -> str:
        """Person profile playbook."""
        return person_profile_text()

    return server


def _resolve_workspace(workspace_name: str | None) -> pathlib.Path:
    from osinthound import config as cfg
    if workspace_name:
        path = cfg.workspace_root() / f"{workspace_name}.sqlite3"
        if not path.exists():
            raise click.ClickException(f"workspace not found: {path}")
        return path
    try:
        return Workspace.active_path()
    except WorkspaceError as exc:
        raise click.ClickException(str(exc)) from exc


def _serve(workspace_name: str | None, use_http: bool) -> None:
    if not HAS_MCP:
        raise click.ClickException(
            "the MCP server needs the optional 'mcp' extra: "
            "pip install 'osinthound[mcp]' (or: uv pip install mcp)")
    server = build_server(_resolve_workspace(workspace_name))
    if use_http:
        click.echo(f"osinthound MCP server on http://{MCP_HTTP_HOST}:"
                   f"{MCP_HTTP_PORT}/mcp (streamable HTTP)")
        server.run(transport="streamable-http",
                   host=MCP_HTTP_HOST, port=MCP_HTTP_PORT)
    else:
        server.run(transport="stdio")


@click.group("mcp", invoke_without_command=True)
@click.option("--workspace", "workspace_name", default=None,
              help="Workspace name; defaults to the active workspace.")
@click.option("--http", "use_http", is_flag=True,
              help="Serve streamable HTTP on 127.0.0.1:9876 instead of stdio.")
@click.pass_context
def mcp(ctx: click.Context, workspace_name: str | None,
        use_http: bool) -> None:
    """Run the MCP server for AI-assisted investigation (stdio by default)."""
    if ctx.invoked_subcommand is None:
        _serve(workspace_name, use_http)


@mcp.command("run")
@click.option("--workspace", "workspace_name", default=None,
              help="Workspace name; defaults to the active workspace.")
@click.option("--http", "use_http", is_flag=True,
              help="Serve streamable HTTP on 127.0.0.1:9876 instead of stdio.")
def run_cmd(workspace_name: str | None, use_http: bool) -> None:
    """Start the MCP server (same as invoking the group directly)."""
    _serve(workspace_name, use_http)
