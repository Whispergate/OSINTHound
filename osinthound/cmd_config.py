"""osinthound config: manage ~/.osinthound/osinthound.cfg and API sources."""

from __future__ import annotations

import json
import os
import subprocess

import click
from rich.console import Console
from rich.table import Table

from osinthound import config as cfg

console = Console()


@click.group("config")
def config() -> None:
    """Manage the config file and API key sources."""


@config.command("init")
@click.option("--force", is_flag=True, help="Overwrite an existing config.")
def init(force: bool) -> None:
    """Write the commented config template."""
    path, created = cfg.init_config(force=force)
    if created:
        console.print(f"[green]wrote[/green] {path}")
    else:
        console.print(f"[yellow]already exists[/yellow] {path} (use --force)")
    if cfg.is_group_readable(path):
        console.print(
            "[red]warning:[/red] the config is group/world readable; "
            "run 'chmod 600' on it since it holds API keys")


@config.command("path")
def path() -> None:
    """Print the resolved config path."""
    console.print(str(cfg.config_path()))


@config.command("edit")
def edit() -> None:
    """Open the config in the configured editor."""
    cfg.init_config()
    editor = cfg.get_core("editor") or os.environ.get("EDITOR", "vim")
    try:
        subprocess.run([editor, str(cfg.config_path())], check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise click.ClickException(f"editor failed: {exc}") from exc


@config.command("show")
def show() -> None:
    """Print the effective config with all keys masked."""
    table = Table(title="API sources (keys masked)")
    table.add_column("Source")
    table.add_column("Configured")
    table.add_column("Key")
    table.add_column("From")
    parser = cfg.load_config()
    for source, (env_suffix, section, fields) in cfg.API_SOURCES.items():
        env_key = os.environ.get(f"OSINTHOUND_{env_suffix}_API_KEY") or \
            os.environ.get(f"OSINTHOUND_{env_suffix}_TOKEN")
        if env_key:
            table.add_row(source, "yes", cfg.mask(env_key), "environment")
            continue
        value = parser.get(section, fields[0], fallback="")
        table.add_row(source, "yes" if value else "no",
                      cfg.mask(value or None), "file" if value else "-")
    console.print(table)
    console.print(f"workspace root: [bold]{cfg.workspace_root()}[/bold]")
    console.print(f"max passive level: {cfg.max_passive_level()}")


@config.command("check")
def check() -> None:
    """Probe every configured source with one cheap authenticated request."""
    table = Table(title="Source status")
    table.add_column("Source")
    table.add_column("Configured")
    table.add_column("Probe")
    results = {}
    for source in sorted(cfg.API_SOURCES):
        key = cfg.api_key(source)
        if not key:
            table.add_row(source, "no", "-")
            results[source] = {"configured": False}
            continue
        ok, detail = _probe(source)
        results[source] = {"configured": True, "probe": detail, "ok": ok}
        color = "green" if ok else "red"
        table.add_row(source, "yes", f"[{color}]{detail}[/{color}]")
    console.print(table)
    out = click.prompt(
        "write full results to a json file? enter a path or empty to skip",
        default="", show_default=False)
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        console.print(f"[green]wrote[/green] {out}")


def _probe(source: str) -> tuple[bool, str]:
    """One cheap authenticated call per source. Never prints key material."""
    import urllib.request
    key = cfg.api_key(source) or ""
    try:
        if source == "virustotal":
            request = urllib.request.Request(
                "https://www.virustotal.com/api/v3/users/self",
                headers={"x-apikey": key})
        elif source == "shodan":
            request = urllib.request.Request(
                f"https://api.shodan.io/account/profile?key={key}")
        elif source == "dehashed":
            user = cfg.credentials(source).get("username", "")
            import base64
            basic = base64.b64encode(f"{user}:{key}".encode()).decode()
            request = urllib.request.Request(
                "https://api.dehashed.com/balance",
                headers={"Authorization": f"Basic {basic}"})
        else:
            # generic sources: probing varies by API; report configured-only
            return True, "configured (no probe implemented)"
        with urllib.request.urlopen(request, timeout=10) as resp:
            return resp.status == 200, f"probe ok ({resp.status})"
    except Exception as exc:  # noqa: BLE001 - probe must never crash the CLI
        return False, f"probe failed: {exc.__class__.__name__}"
