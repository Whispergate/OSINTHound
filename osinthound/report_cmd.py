"""osinthound report: ICD 203 markdown product and workspace summary tables."""

from __future__ import annotations

import datetime as _dt
import json
import pathlib

import click
from rich.console import Console
from rich.table import Table

from osinthound.cli import ensure_workspace
from osinthound.report import render
from osinthound.workspace import Workspace

console = Console()


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


@click.group("report")
def report() -> None:
    """Generate an ICD 203-style analytic report from the workspace."""


@report.command("build")
@click.option("--out", "-o", "out_path", required=True,
              type=click.Path(dir_okay=False, path_type=pathlib.Path),
              help="Output markdown file.")
@click.option("--redact", is_flag=True,
              help="Replace third-party personal names with role labels "
                   "and write a sanitization log next to the output.")
def build_cmd(out_path: pathlib.Path, redact: bool) -> None:
    """Render the workspace as a markdown report."""
    workspace = ensure_workspace()
    text, mapping = render(workspace, redact=redact)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")
    if redact:
        log_path = out_path.with_name(out_path.name + ".sanitization.json")
        log = {
            "generated_at": _utcnow(),
            "output": str(out_path),
            "replacements": dict(sorted(mapping.items())),
        }
        log_path.write_text(
            json.dumps(log, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(
            f"[green]report[/green]: wrote {out_path} "
            f"({len(mapping)} personal names redacted; log: {log_path})")
    else:
        console.print(f"[green]report[/green]: wrote {out_path}")


@report.command("summary")
def summary_cmd() -> None:
    """Print workspace counts by entity kind, artifact source, and likelihood."""
    workspace = ensure_workspace()

    by_kind: dict[str, int] = {}
    for entity in workspace.entities():
        by_kind[entity.kind] = by_kind.get(entity.kind, 0) + 1
    kind_table = Table(title="Entities by kind")
    kind_table.add_column("Kind")
    kind_table.add_column("Count", justify="right")
    for kind in sorted(by_kind):
        kind_table.add_row(kind, str(by_kind[kind]))

    by_source: dict[str, int] = {}
    by_likelihood: dict[str, int] = {}
    artifacts = workspace.artifacts()
    for artifact in artifacts:
        by_source[artifact.source] = by_source.get(artifact.source, 0) + 1
        by_likelihood[artifact.likelihood] = by_likelihood.get(
            artifact.likelihood, 0) + 1

    source_table = Table(title="Artifacts by source")
    source_table.add_column("Source")
    source_table.add_column("Count", justify="right")
    for source in sorted(by_source):
        source_table.add_row(source, str(by_source[source]))

    from osinthound.models import LIKELIHOOD
    likelihood_table = Table(title="Artifacts by likelihood (ICD 203)")
    likelihood_table.add_column("Likelihood")
    likelihood_table.add_column("Count", justify="right")
    for term in LIKELIHOOD:
        if term in by_likelihood:
            likelihood_table.add_row(term, str(by_likelihood[term]))

    stats = workspace.stats()
    console.print(
        f"workspace: {stats['entities']} entities, {stats['edges']} edges, "
        f"{stats['artifacts']} artifacts, {stats['runs']} runs")
    console.print(kind_table)
    console.print(source_table)
    console.print(likelihood_table)
