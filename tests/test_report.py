"""Report renderer and CLI tests: ICD 203 terms, provenance, redaction.

Runs offline against the ws fixture from conftest.py (temp OSINTHOUND_HOME).
"""

from __future__ import annotations

import json
import pathlib

import pytest
from click.testing import CliRunner

from osinthound import models
from osinthound.cli import main
from osinthound.report import assert_no_mixing
from osinthound.workspace import Workspace


def _populate(workspace: Workspace) -> None:
    person = workspace.upsert_entity(
        models.K_PERSON, "john doe", "John Doe", confidence="low")
    domain = workspace.upsert_entity(
        models.K_DOMAIN, "example.com", "example.com", confidence="medium")
    workspace.add_artifact(
        person.id, source="crtsh", url="https://crt.sh/?q=john+doe",
        query="certificate transparency search for john doe",
        likelihood="likely", reliability="B2")
    workspace.add_artifact(
        domain.id, source="virustotal",
        url="internal://unavailable/virustotal",
        query="source unavailable: no api key configured",
        likelihood="almost-no-chance", reliability="F6")
    workspace.add_edge(
        domain.id, person.id, models.E_OWNS_DOMAIN,
        evidence="rdap registrant contact", confidence="low")


def test_report_build_likelihood_terms_and_appendix(ws: Workspace, tmp_path):
    _populate(ws)
    out = tmp_path / "report.md"
    result = CliRunner().invoke(main, ["report", "build", "--out", str(out)])
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    # The ICD 203 likelihood scale is stated in full.
    for term in models.LIKELIHOOD:
        assert term in text
    # Provenance appendix lists every artifact with source, url, query, hash
    # column headers and both artifacts' sources.
    appendix = text.split("## Artifact appendix", 1)[1]
    for source in ("crtsh", "virustotal"):
        assert source in appendix
    for header in ("Source", "URL", "Query", "Retrieved", "Content hash"):
        assert header in appendix
    assert "https://crt.sh/?q=john+doe" in appendix
    assert "internal://unavailable/virustotal" in appendix


def test_report_findings_and_gaps_sections(ws: Workspace, tmp_path):
    _populate(ws)
    out = tmp_path / "report.md"
    result = CliRunner().invoke(main, ["report", "build", "--out", str(out)])
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    assert "## Findings" in text
    assert "crtsh (" in text  # sources carry retrieval dates
    assert "## Assumptions and gaps" in text
    assert "Source-unavailable artifacts" in text
    assert "no api key configured" in text
    assert "Low-confidence entities" in text
    assert "John Doe" in text  # unredacted build keeps real names


def test_report_redact_replaces_names_and_writes_log(ws: Workspace, tmp_path):
    _populate(ws)
    out = tmp_path / "report.md"
    result = CliRunner().invoke(
        main, ["report", "build", "--out", str(out), "--redact"])
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    assert "John Doe" not in text
    assert "Person 1" in text
    log_path = tmp_path / "report.md.sanitization.json"
    assert log_path.is_file()
    log = json.loads(log_path.read_text(encoding="utf-8"))
    assert log["replacements"]["John Doe"] == "Person 1"
    assert log["output"] == str(out)


def test_report_summary_tables(ws: Workspace):
    _populate(ws)
    result = CliRunner().invoke(main, ["report", "summary"])
    assert result.exit_code == 0, result.output
    assert "OS_Person" in result.output
    assert "crtsh" in result.output
    assert "likely" in result.output


def test_report_build_requires_workspace(ws_root, tmp_path):
    # No active workspace marker: the command must fail cleanly.
    result = CliRunner().invoke(
        main, ["report", "build", "--out", str(tmp_path / "x.md")])
    assert result.exit_code != 0


def test_no_mixing_helper():
    assert_no_mixing("Evidence for 3 findings is assessed at the likely level.")
    assert_no_mixing("4 entities carry high confidence.")
    with pytest.raises(ValueError):
        assert_no_mixing("The claim is very-likely with high confidence.")
    with pytest.raises(ValueError):
        assert_no_mixing("Low confidence supports an almost-certain estimate.")
