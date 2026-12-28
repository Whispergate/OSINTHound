"""tools_bridge tests: discovery shape, timeout handling. No real OSINT tools
and no network; shutil.which is monkeypatched, subprocess runs are local."""

from __future__ import annotations

import sys

import osinthound.tools_bridge as tb


def test_available_tools_shape(monkeypatch):
    fake = {"jq": "/usr/bin/jq", "amass": None}
    monkeypatch.setattr(tb.shutil, "which", lambda name: fake.get(name))
    monkeypatch.setattr(tb, "_probe_version", lambda path, timeout=5.0: "jq-1.6")
    tools = tb.available_tools()
    assert set(tools) == {"jq"}
    assert tools["jq"] == "jq-1.6"


def test_available_tools_falls_back_to_path(monkeypatch):
    monkeypatch.setattr(
        tb.shutil, "which",
        lambda name: "/usr/bin/jq" if name == "jq" else None)
    monkeypatch.setattr(tb, "_probe_version", lambda path, timeout=5.0: "")
    assert tb.available_tools(["jq"]) == {"jq": "/usr/bin/jq"}


def test_available_tools_default_names_are_the_toolchain():
    assert set(tb.TOOL_NAMES) == {
        "theHarvester", "amass", "subfinder", "sherlock", "maigret",
        "holehe", "exiftool", "jq", "shodan", "censys", "bbot"}


def test_run_tool_success(monkeypatch):
    monkeypatch.setattr(
        tb.shutil, "which",
        lambda name: sys.executable if name == "python" else None)
    code, out, err = tb.run_tool("python", ["-c", "print('hello')"], timeout=30)
    assert code == 0
    assert "hello" in out
    assert err == ""


def test_run_tool_hard_timeout(monkeypatch):
    monkeypatch.setattr(
        tb.shutil, "which",
        lambda name: sys.executable if name == "python" else None)
    code, out, err = tb.run_tool(
        "python", ["-c", "import time; time.sleep(30)"], timeout=2)
    assert code == tb.EXIT_TIMEOUT == 124
    assert "timeout" in err.lower()


def test_run_tool_missing_returns_127(monkeypatch):
    monkeypatch.setattr(tb.shutil, "which", lambda name: None)
    code, out, err = tb.run_tool("definitely-not-installed", [])
    assert code == tb.EXIT_NOT_FOUND == 127
    assert "not found" in err
