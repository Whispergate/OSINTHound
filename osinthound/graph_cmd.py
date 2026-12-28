"""osinthound graph: build and inspect the local graph."""

from __future__ import annotations

import click
from rich.console import Console
from rich.table import Table

from osinthound.cli import ensure_workspace, pass_workspace
from osinthound.graph import build, neighbors
from osinthound.models import Entity
from osinthound.workspace import Workspace

console = Console()


@click.group("graph")
def graph() -> None:
    """Build and inspect the local graph from collected data."""


@graph.command("build")
@pass_workspace
def build_cmd(workspace: Workspace) -> None:
    """Build the graph from workspace entities and edges."""
    result = build(workspace)
    console.print(
        f"[green]graph[/green]: {len(result.nodes)} nodes, "
        f"{len(result.edges)} edges")


@graph.command("neighbors")
@click.argument("entity_key")
@click.option("--kind", default=None, help="Filter by edge kind.")
@pass_workspace
def neighbors_cmd(workspace: Workspace, entity_key: str, kind: str | None) -> None:
    """List entities adjacent to one entity."""
    target = None
    for entity in workspace.entities():
        if entity.key == entity_key.lower() or entity.display == entity_key:
            target = entity
            break
    if target is None:
        raise click.ClickException(f"entity not found: {entity_key}")
    table = Table(title=f"Neighbors of {target.display}")
    table.add_column("Entity")
    table.add_column("Kind")
    table.add_column("Edge")
    table.add_column("Confidence")
    for adjacent, edge in neighbors(workspace, target.id,
                                    [kind] if kind else None):
        table.add_row(adjacent.display, adjacent.kind, edge["kind"],
                      edge["confidence"])
    console.print(table)


@graph.command("promote")
@click.option("--ids", required=True,
              help="Comma-separated entity ids to promote.")
@click.option("--reason", required=True,
              help="Why this promotion is justified; stored as evidence.")
@pass_workspace
def promote_cmd(workspace: Workspace, ids: str, reason: str) -> None:
    """Promote enumerated entities to verified graph entities.

    This is the human approval step for MCP-proposed promotions: the server
    returns requires_confirmation with this exact command, and the operator
    decides.
    """
    parsed = []
    for raw in ids.split(","):
        raw = raw.strip()
        if not raw.isdigit():
            raise click.ClickException(f"entity id must be a number: {raw!r}")
        parsed.append(int(raw))
    if not reason.strip():
        raise click.ClickException("--reason is required; promotions are evidence")
    run = workspace.record_run(
        "graph.promote", f"ids={ids} reason={reason}", initiator="human")
    promoted = []
    for entity_id in parsed:
        row = workspace.conn.execute(
            "SELECT * FROM entities WHERE id=?", (entity_id,)).fetchone()
        if row is None:
            console.print(f"[yellow]skipped[/yellow] id {entity_id}: not found")
            continue
        entity = Entity.from_row(dict(row))
        entity.confidence = "high"
        entity.attrs["verified"] = True
        workspace.conn.execute(
            "UPDATE entities SET confidence=?, attrs=? WHERE id=?",
            (entity.confidence, entity.to_row()["attrs"], entity_id))
        workspace.add_artifact(
            entity_id=entity_id, source="analyst",
            url=f"internal://promotion/{entity_id}",
            query=reason, likelihood="almost-certain", reliability="A1",
            tags=["verified", "promotion"], run_id=run)
        promoted.append(entity.display)
        # raise the confidence of every edge this entity participates in
        for table_side, column in (("edges", "src_id"), ("edges", "dst_id")):
            workspace.conn.execute(
                f"UPDATE {table_side} SET confidence='high' WHERE {column}=?",
                (entity_id,))
    workspace.conn.commit()
    workspace.finish_run(run, ok=True)
    console.print(f"[green]promoted[/green] {len(promoted)} entities: "
                  + ", ".join(promoted))
