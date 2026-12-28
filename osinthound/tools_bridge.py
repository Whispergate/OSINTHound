"""Subprocess wrappers for external OSINT tooling.

The Docker image ships the full toolchain; on a bare install the collectors
invoke these tools opportunistically if present, never required.

Discipline:
- discovery is by executable name via shutil.which, plus a cheap --version
  probe with a short timeout so a hung tool never blocks startup
- run_tool() enforces a hard timeout and returns (returncode, stdout, stderr);
  a timeout is reported as exit code 124 with a note in stderr
- the caller must record tool name and version (from available_tools) in the
  runs row, so a Docker run is reproducible from its image digest
- tests never touch the network and never require real tools; they
  monkeypatch shutil.which instead
"""

from __future__ import annotations

import shutil
import subprocess

# Tools the collectors can bridge to, discovered by executable name.
TOOL_NAMES = (
    "theHarvester",
    "amass",
    "subfinder",
    "sherlock",
    "maigret",
    "holehe",
    "exiftool",
    "jq",
    "shodan",
    "censys",
    "bbot",
)

VERSION_PROBE_TIMEOUT = 5.0
DEFAULT_TOOL_TIMEOUT = 120.0
EXIT_NOT_FOUND = 127
EXIT_TIMEOUT = 124


def _probe_version(path: str, timeout: float = VERSION_PROBE_TIMEOUT) -> str:
    """Return the first line of `tool --version`, or "" if the probe fails."""
    try:
        proc = subprocess.run(
            [path, "--version"], capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return ""
    first = (proc.stdout or proc.stderr or "").strip().splitlines()
    return first[0].strip() if first else ""


def available_tools(names: tuple[str, ...] | list[str] | None = None,
                    probe: bool = True,
                    timeout: float = VERSION_PROBE_TIMEOUT) -> dict[str, str]:
    """Discover external tools by name. Returns {name: version or path}.

    Only tools found on PATH are included. The value is the --version output
    when the probe succeeds, otherwise the resolved path. Callers record
    tool + version in the runs row for reproducibility.
    """
    found: dict[str, str] = {}
    for name in (names if names is not None else TOOL_NAMES):
        path = shutil.which(name)
        if not path:
            continue
        version = _probe_version(path, timeout=timeout) if probe else ""
        found[name] = version or path
    return found


def run_tool(name: str, args: list[str],
             timeout: float = DEFAULT_TOOL_TIMEOUT) -> tuple[int, str, str]:
    """Run an external tool with a hard timeout.

    Returns (returncode, stdout, stderr). A missing tool returns exit code
    127 with an explanatory stderr. A timeout kills the process and returns
    exit code 124 with a note appended to stderr. The caller is responsible
    for recording tool name and version in the runs row.
    """
    path = shutil.which(name)
    if not path:
        return EXIT_NOT_FOUND, "", f"osinthound tools: {name!r} not found on PATH"
    try:
        proc = subprocess.run(
            [path, *args], capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        stdout = _as_text(exc.stdout)
        stderr = _as_text(exc.stderr)
        stderr += ("" if not stderr else "\n")
        stderr += (
            f"osinthound tools: {name} exceeded the {timeout}s hard timeout "
            f"and was killed")
        return EXIT_TIMEOUT, stdout, stderr


def _as_text(data: object) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)
