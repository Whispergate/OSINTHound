"""osinthound workspace: create, switch, inspect collection workspaces."""

from __future__ import annotations

import pathlib

import click
from rich.console import Console
from rich.table import Table

from osinthound import config as cfg
from osinthound.workspace import Workspace, WorkspaceError

console = Console()


@click.group("workspace")
def workspace() -> None:
    """Create, switch, and inspect collection workspaces."""


@workspace.command("init")
@click.argument("name")
@click.option("--authorized-note", default="",
              help="Authorization note recorded with the case.")
@click.option("--i-am-authorized", is_flag=True,
              help="Confirm you are authorized for this investigation.")
def init(name: str, authorized_note: str, i_am_authorized: bool) -> None:
    """Create a new workspace. Requires --i-am-authorized."""
    if not i_am_authorized:
        raise click.ClickException(
            "workspace init requires --i-am-authorized; collection is for "
            "investigations you are authorized to run")
    try:
        ws = Workspace.init(name, authorized_note=authorized_note)
    except WorkspaceError as exc:
        raise click.ClickException(str(exc)) from exc
    console.print(f"[green]created workspace[/green] {ws.path}")
    ws.close()  # init's handle is done; use() opens the session connection
    Workspace.use(name)
    console.print(f"[green]active workspace[/green] set to {name}")


@workspace.command("use")
@click.argument("name")
def use(name: str) -> None:
    """Set the active workspace."""
    try:
        ws = Workspace.use(name)
    except WorkspaceError as exc:
        raise click.ClickException(str(exc)) from exc
    console.print(f"[green]active workspace[/green] {name} ({ws.path})")


@workspace.command("list")
def list_() -> None:
    """List workspaces under the configured root."""
    root = cfg.workspace_root()
    if not root.is_dir():
        console.print("[yellow]no workspaces yet[/yellow]")
        return
    table = Table(title="Workspaces")
    table.add_column("Name")
    table.add_column("Path")
    for path in sorted(root.glob("*.sqlite3")):
        table.add_row(path.stem, str(path))
    console.print(table)


@workspace.command("status")
def status() -> None:
    """Show entity/artifact/run counts for the active workspace."""
    try:
        ws = Workspace(Workspace.active_path())
    except WorkspaceError as exc:
        raise click.ClickException(str(exc)) from exc
    counts = ws.stats()
    console.print(f"workspace: [bold]{ws.path.name}[/bold]")
    for key, value in counts.items():
        console.print(f"  {key}: {value}")
    entities = ws.entities()
    if entities:
        by_kind: dict[str, int] = {}
        for entity in entities:
            by_kind[entity.kind] = by_kind.get(entity.kind, 0) + 1
        console.print("  by kind: " + ", ".join(
            f"{kind}={n}" for kind, n in sorted(by_kind.items())))
