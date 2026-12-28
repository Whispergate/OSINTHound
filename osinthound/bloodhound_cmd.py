"""osinthound bloodhound: export, push, clear, bundle, icons.

The click layer stays thin: graph emission lives in opengraph.py, the
transport (chunked upload, extension install, datapipe wait, clear) lives in
bloodhound.py, and icons live in icons.py.
"""

from __future__ import annotations

import os

import click
from rich.console import Console

from osinthound.bloodhound import (BloodHoundError, Client, build_bundle,
                                   clear as clear_osint, find_schema_dir,
                                   push, schema_version)
from osinthound.icons import apply as apply_icons
from osinthound.opengraph import build_graph, validate_payload, write_graph

console = Console()


def _resolve_connection(url: str | None, token_id: str | None,
                        token_key: str | None, jwt: str | None) -> dict:
    """Merge CLI flags over env/config, then validate the pair.

    Precedence: CLI flag > OSINTHOUND_BLOODHOUND_* env > BH_* legacy env >
    ~/.osinthound/osinthound.cfg [bloodhound]. Raises a ClickException when
    the URL or any credential is missing.
    """
    from osinthound import config as cfg
    resolved = cfg.bloodhound_config()
    if url:
        resolved["url"] = url
    if token_id:
        resolved["token_id"] = token_id
    if token_key:
        resolved["token_key"] = token_key
    if jwt:
        resolved["jwt"] = jwt
    if not resolved["url"]:
        raise click.ClickException(
            "no BloodHound URL: pass --url or set [bloodhound] url in "
            + str(cfg.config_path()))
    if not resolved["jwt"] and not (resolved["token_id"]
                                    and resolved["token_key"]):
        raise click.ClickException(
            "no BloodHound credentials: pass --token-id/--token-key or "
            "--jwt, or set them in the [bloodhound] section of "
            + str(cfg.config_path()))
    return resolved


def _token_options(fn):
    fn = click.option("--token-key", default=None,
                      help="API token key (default: config/env).")(fn)
    fn = click.option("--token-id", default=None,
                      help="API token id (default: config/env).")(fn)
    fn = click.option("--url", default=None,
                      help="BloodHound base URL (default: config/env).")(fn)
    return fn


@click.group("bloodhound")
def bloodhound() -> None:
    """Export OpenGraph JSON, install the schema, push to BloodHound."""


@bloodhound.command("export")
@click.option("-o", "--output", "output", required=True,
              help="Output OpenGraph JSON file.")
def export_cmd(output: str) -> None:
    """Write the workspace graph as an OpenGraph JSON payload."""
    from osinthound.cli import ensure_workspace
    workspace = ensure_workspace()
    payload = build_graph(workspace)
    problems = validate_payload(payload)
    if problems:
        raise click.ClickException(
            "payload failed validation: " + "; ".join(problems))
    write_graph(payload, output)
    graph = payload["graph"]
    console.print(
        f"[green]wrote[/green] {len(graph['nodes'])} nodes, "
        f"{len(graph['edges'])} edges to {output}")


@bloodhound.command("push")
@_token_options
@click.option("--jwt", default=None,
              help="Session JWT instead of an API token (default: config/env).")
@click.option("--timeout", default=600, show_default=True,
              help="Seconds to wait for the datapipe analysis.")
@click.option("--poll-interval", default=5.0, show_default=True,
              help="Seconds between datapipe status polls.")
@click.option("--schema-dir", default=None,
              help="schema/ directory to install first (default: auto).")
@click.option("--skip-schema", is_flag=True,
              help="Do not install the extension bundle before the upload.")
def push_cmd(url: str | None, token_id: str | None, token_key: str | None,
             jwt: str | None, timeout: int, poll_interval: float,
             schema_dir: str | None, skip_schema: bool) -> None:
    """Push the workspace graph to BloodHound and wait for ingest."""
    from osinthound.cli import ensure_workspace
    workspace = ensure_workspace()
    connection = _resolve_connection(url, token_id, token_key, jwt)
    payload = build_graph(workspace)
    problems = validate_payload(payload)
    if problems:
        raise click.ClickException(
            "payload failed validation: " + "; ".join(problems))

    import pathlib
    import tempfile

    schema_zip = None
    tmp = None
    try:
        if not skip_schema:
            schema_path = find_schema_dir(schema_dir)
            if schema_path is None:
                console.print("[yellow]no schema/ directory found;"
                              " pushing payload only[/yellow]")
            else:
                tmp = tempfile.TemporaryDirectory()
                schema_zip = build_bundle(
                    schema_path, pathlib.Path(tmp.name)
                    / f"OSINTHound-{schema_version(schema_path)}.zip")
                console.print(
                    f"[green]schema bundle[/green] {schema_zip.name}")
        client = Client(connection["url"], token_id=connection["token_id"],
                        token_key=connection["token_key"],
                        jwt=connection["jwt"])
        filename = f"osinthound-{workspace.path.stem}.json"
        done = push(client, payload, filename, schema_zip=schema_zip,
                    timeout=timeout, poll_interval=poll_interval)
    except (BloodHoundError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        # cleanup covers bundle-build failures too, not just the upload
        if tmp is not None:
            tmp.cleanup()
    if done:
        console.print("[green]pushed[/green] "
                      f"{len(payload['graph']['nodes'])} nodes, "
                      f"{len(payload['graph']['edges'])} edges;"
                      " datapipe analysis complete")
    else:
        raise click.ClickException(
            f"BloodHound did not finish the analysis in {timeout} seconds")


@bloodhound.command("clear")
@_token_options
@click.option("--jwt", default=None,
              help="Session JWT instead of an API token (default: config/env).")
@click.option("--timeout", default=600, show_default=True,
              help="Seconds to wait for the datapipe analysis.")
@click.option("--poll-interval", default=5.0, show_default=True,
              help="Seconds between datapipe status polls.")
def clear_cmd(url: str | None, token_id: str | None, token_key: str | None,
              jwt: str | None, timeout: int, poll_interval: float) -> None:
    """Delete every OS_* edge kind from BloodHound, then wait for analysis."""
    from osinthound.cli import ensure_workspace
    ensure_workspace()
    connection = _resolve_connection(url, token_id, token_key, jwt)
    try:
        client = Client(connection["url"], token_id=connection["token_id"],
                        token_key=connection["token_key"],
                        jwt=connection["jwt"])
        done = clear_osint(client, timeout=timeout, poll_interval=poll_interval)
    except (BloodHoundError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if done:
        console.print("[green]cleared[/green] OSINTHound edges;"
                      " datapipe analysis complete")
    else:
        raise click.ClickException(
            f"BloodHound did not finish the analysis in {timeout} seconds")


@bloodhound.command("bundle")
@click.option("-o", "--output", "output", default=None,
              help="Output zip (default: OSINTHound-v<version>.zip).")
@click.option("--schema-dir", default=None,
              help="schema/ directory to bundle (default: auto).")
def bundle_cmd(output: str | None, schema_dir: str | None) -> None:
    """Build the extension bundle zip from the schema/ directory."""
    schema_path = find_schema_dir(schema_dir)
    if schema_path is None:
        raise click.ClickException(
            "no schema/ directory found; pass --schema-dir or set"
            " OSINTHOUND_SCHEMA_DIR")
    try:
        bundle = build_bundle(schema_path, output)
    except BloodHoundError as exc:
        raise click.ClickException(str(exc)) from exc
    console.print(
        f"[green]wrote[/green] {bundle} (schema version "
        f"{schema_version(schema_path)})")


@bloodhound.command("icons")
@_token_options
@click.option("--jwt", default=None,
              help="Session JWT instead of an API token (default: config/env).")
@click.option("--color", default=None,
              help="Override every kind's color with one color.")
def icons_cmd(url: str | None, token_id: str | None, token_key: str | None,
              jwt: str | None, color: str | None) -> None:
    """Apply per-kind node icons in BloodHound."""
    connection = _resolve_connection(url, token_id, token_key, jwt)
    try:
        failed = apply_icons(connection["url"],
                             token_id=connection["token_id"],
                             token_key=connection["token_key"],
                             jwt=connection["jwt"], color=color)
    except (BloodHoundError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if failed:
        raise click.ClickException(f"{failed} kinds failed to update")
    console.print("[green]icons applied[/green]")
