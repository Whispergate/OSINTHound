"""OSINTHound click application root.

Command groups register lazily so a broken optional module never breaks the
whole CLI: each module owns its own file and click group, and registration
is tolerant of modules that are not built yet (phased development).
"""

from __future__ import annotations

import functools

import click

from osinthound import __version__
from osinthound.workspace import Workspace, WorkspaceError


def ensure_workspace() -> Workspace:
    try:
        path = Workspace.active_path()
    except WorkspaceError as exc:
        raise click.ClickException(str(exc)) from exc
    if not path.exists():
        # a stale active_workspace marker (deleted or moved db) must not be
        # silently healed into a fresh empty database: say so instead
        raise click.ClickException(
            f"active workspace file is missing: {path}; restore it or run "
            "'osinthound workspace use <name>' to pick another workspace")
    return Workspace(path)


def pass_workspace(f):
    """Inject the active workspace, opening it at most once per invocation."""

    @click.pass_context
    @functools.wraps(f)
    def wrapper(ctx: click.Context, *args, **kwargs):
        ctx.ensure_object(dict)
        if "workspace" not in ctx.obj:
            ctx.obj["workspace"] = ensure_workspace()
        return ctx.invoke(f, ctx.obj["workspace"], *args, **kwargs)

    return wrapper


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="osinthound")
@click.pass_context
def main(ctx: click.Context) -> None:
    """OSINTHound: OSINT collection and analysis with BloodHound output.

    Start with 'workspace init', then 'workspace use', then collect.
    Every finding carries source, timestamp, and query as provenance.
    """
    ctx.ensure_object(dict)


# Always-available commands.
from osinthound.cmd_workspace import workspace  # noqa: E402
from osinthound.cmd_config import config  # noqa: E402
main.add_command(workspace)
main.add_command(config)

# Collection and output groups load lazily; each module defines its own
# click group. Registration is tolerant:
# a module that fails to import shows up as an error only when invoked.
_LAZY_GROUPS = {
    "domain": ("osinthound.collect.domain", "domain"),
    "email": ("osinthound.collect.email", "email"),
    "username": ("osinthound.collect.username", "username"),
    "graph": ("osinthound.graph_cmd", "graph"),
    "mcp": ("osinthound.mcp_server", "mcp"),
    "bloodhound": ("osinthound.bloodhound_cmd", "bloodhound"),
    "report": ("osinthound.report_cmd", "report"),
    "bbot": ("osinthound.collect.bbot", "bbot"),
    "console": ("osinthound.console", "console_cmd"),
}

for _name, (_module, _attr) in _LAZY_GROUPS.items():
    try:
        _mod = __import__(_module, fromlist=[_attr])
        main.add_command(getattr(_mod, _attr))
    except ImportError:
        pass  # phased development: the group appears when its module lands


if __name__ == "__main__":  # pragma: no cover
    main()
