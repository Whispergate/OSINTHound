"""Shared pytest fixtures: temp workspaces, isolated config, offline HTTP."""

from __future__ import annotations

import pathlib

import pytest

from osinthound.workspace import Workspace


@pytest.fixture()
def ws_root(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    """Point OSINTHOUND_HOME at a temp dir so tests never touch ~/.osinthound."""
    home = tmp_path / ".osinthound"
    monkeypatch.setenv("OSINTHOUND_HOME", str(home))
    (home / "workspaces").mkdir(parents=True)
    return home / "workspaces"


@pytest.fixture()
def ws(ws_root: pathlib.Path) -> Workspace:
    workspace = Workspace.init("test", root=ws_root, authorized_note="pytest")
    Workspace.use("test", root=ws_root)
    return workspace
