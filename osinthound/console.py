"""Interactive console: the objection-style explore session.

Runs collection commands without the 'osinthound' prefix, prints results as
rich tables, and keeps one workspace open for the session.
"""

from __future__ import annotations

import shlex

import click
from prompt_toolkit import PromptSession
from prompt_toolkit.completion import WordCompleter
from rich.console import Console

from osinthound.cli import main, ensure_workspace

console = Console()

def banner() -> str:
    """Render the startup banner; falls back to plain text without pyfiglet."""
    try:
        import pyfiglet
        art = pyfiglet.figlet_format("OSINTHound", font="slant").rstrip()
    except ImportError:
        art = "OSINTHound"
    from osinthound import __doc__
    return art + "\n" + __doc__.strip()


@main.command("console")
@click.argument("workspace_name", required=False)
def console_cmd(workspace_name: str | None) -> None:
    """Interactive exploration console (exit with 'quit')."""
    ensure_workspace()
    console.print(banner(), style="cyan")
    commands = sorted(main.commands.keys())
    completer = WordCompleter(commands, sentence=True)
    session: PromptSession[str] | None = None
    try:
        session = PromptSession(completer=completer)
    except Exception:
        # piped stdin or a non-Windows-console host: plain input() still works
        session = None
    while True:
        try:
            if session is not None:
                line = session.prompt("osinthound> ").strip()
            else:
                line = input("osinthound> ").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("[dim]bye[/dim]")
            return
        if not line:
            continue
        if line in ("quit", "exit", "q"):
            return
        if line in ("help", "?"):
            console.print("commands: " + ", ".join(commands))
            continue
        try:
            args = shlex.split(line)
        except ValueError as exc:
            console.print(f"[red]parse error:[/red] {exc}")
            continue
        try:
            main(args, prog_name="osinthound", standalone_mode=False)
        except click.ClickException as exc:
            console.print(f"[red]error:[/red] {exc.format_message()}")
        except click.exceptions.Abort:
            console.print("[yellow]aborted[/yellow]")
        except SystemExit:
            pass  # click tries to exit after --help; keep the session alive
