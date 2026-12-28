"""CLI smoke tests: root group, lazy registration, workspace flow."""

from __future__ import annotations

from click.testing import CliRunner

from osinthound.cli import main


def test_root_help_lists_core_groups():
    result = CliRunner().invoke(main, ["--help"])
    assert result.exit_code == 0
    for group in ("workspace", "config", "graph"):
        assert group in result.output


def test_workspace_flow(ws_root):
    runner = CliRunner()
    result = runner.invoke(main, [
        "workspace", "init", "demo", "--i-am-authorized",
        "--authorized-note", "engagement X"])
    assert result.exit_code == 0, result.output
    result = runner.invoke(main, ["workspace", "status"])
    assert result.exit_code == 0, result.output
    assert "entities: 0" in result.output


def test_workspace_init_requires_authorization(ws_root):
    result = CliRunner().invoke(main, ["workspace", "init", "nope"])
    assert result.exit_code != 0
    assert "i-am-authorized" in result.output.lower()


def test_lazy_group_missing_module_is_invisible():
    result = CliRunner().invoke(main, ["--help"])
    # mcp/report/bloodhound modules do not exist yet; the CLI must not break
    assert result.exit_code == 0
