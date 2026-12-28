"""BloodHound connection resolution: config file, env, CLI flag precedence."""

from __future__ import annotations

from click.testing import CliRunner

from osinthound import config as cfg
from osinthound.bloodhound_cmd import _resolve_connection
from osinthound.cli import main


def _write_bloodhound_section(token_id: str, token_key: str,
                              url: str = "http://127.0.0.1:8080") -> None:
    path = cfg.config_path()
    text = path.read_text(encoding="utf-8")
    text = text.replace("url =\n", f"url = {url}\n", 1)
    text = text.replace("token_id =\n", f"token_id = {token_id}\n", 1)
    text = text.replace("token_key =\n", f"token_key = {token_key}\n", 1)
    path.write_text(text, encoding="utf-8")


def test_config_bloodhound_connection(ws_root):
    cfg.init_config()
    _write_bloodhound_section("cfg-id", "cfg-key")
    resolved = cfg.bloodhound_config()
    assert resolved["url"] == "http://127.0.0.1:8080"
    assert resolved["token_id"] == "cfg-id"
    assert resolved["token_key"] == "cfg-key"
    assert resolved["jwt"] is None


def test_env_beats_config_for_connection(ws_root, monkeypatch):
    cfg.init_config()
    _write_bloodhound_section("cfg-id", "cfg-key")
    monkeypatch.setenv("OSINTHOUND_BLOODHOUND_TOKEN_ID", "env-id")
    resolved = cfg.bloodhound_config()
    assert resolved["token_id"] == "env-id"
    assert resolved["token_key"] == "cfg-key"


def test_resolve_connection_config_fallback(ws_root):
    cfg.init_config()
    _write_bloodhound_section("cfg-id", "cfg-key")
    resolved = _resolve_connection(None, None, None, None)
    assert resolved["url"] == "http://127.0.0.1:8080"
    assert resolved["token_id"] == "cfg-id"


def test_resolve_connection_cli_flags_win(ws_root):
    cfg.init_config()
    _write_bloodhound_section("cfg-id", "cfg-key")
    resolved = _resolve_connection("http://10.0.0.1:8080", "flag-id",
                                   "flag-key", None)
    assert resolved["url"] == "http://10.0.0.1:8080"
    assert resolved["token_id"] == "flag-id"
    assert resolved["token_key"] == "flag-key"


def test_resolve_connection_env_beats_config(ws_root, monkeypatch):
    cfg.init_config()
    _write_bloodhound_section("cfg-id", "cfg-key")
    monkeypatch.setenv("OSINTHOUND_BLOODHOUND_TOKEN_KEY", "env-key")
    resolved = _resolve_connection(None, None, None, None)
    assert resolved["token_key"] == "env-key"


def test_push_uses_config_when_flags_absent(ws_root):
    cfg.init_config()
    _write_bloodhound_section("cfg-id", "cfg-key")
    result = CliRunner().invoke(
        main, ["bloodhound", "push", "--skip-schema", "--timeout", "5"])
    # the http layer is not mocked here, so a connection error is fine:
    # what matters is that resolution found url and credentials in the config
    assert "no BloodHound credentials" not in result.output
    assert "no BloodHound URL" not in result.output


def test_push_without_config_fails_with_guidance(ws_root, monkeypatch):
    cfg.init_config()
    # create + use a workspace so connection resolution is what fails
    from osinthound.workspace import Workspace
    Workspace.init("conn-test", root=cfg.workspace_root(),
                   authorized_note="pytest")
    Workspace.use("conn-test", root=cfg.workspace_root())
    result = CliRunner().invoke(
        main, ["bloodhound", "push", "--skip-schema"])
    assert result.exit_code != 0
    assert "no BloodHound URL" in result.output
