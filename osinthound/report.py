"""Markdown report renderer: ICD 203 analytic product from the workspace.

Minimization rules:

- executive summary uses ICD 203 likelihood terms; a helper asserts that no
  single sentence ever mixes a confidence level and a likelihood term
- findings table: claim, sources with retrieval dates, likelihood, gaps
- artifact appendix: every artifact with source, url, query, timestamp,
  content_hash, so every claim is traceable to its provenance
- assumptions and gaps: artifacts at likelihood almost-no-chance (the
  source-unavailable markers written by Collector.source_unavailable) and
  entities at confidence low
- --redact replaces third-party personal names (OS_Person displays) with
  role labels (Person 1, Person 2, ...) and returns the mapping for the
  sanitization log; the log records original -> replacement (Lee Ch9)
"""

from __future__ import annotations

import datetime as _dt
import re

from osinthound.models import (
    Artifact, Entity, LIKELIHOOD, K_PERSON,
)
from osinthound.workspace import Workspace

# Likelihood that marks a source-unavailable collection error artifact.
SOURCE_UNAVAILABLE = "almost-no-chance"

# Disconfirming indicator likelihoods (ICD 203: state them explicitly).
DISCONFIRMING = ("very-unlikely", "unlikely")

_CONFIDENCE_RE = re.compile(r"\b(low|medium|high)\b", re.IGNORECASE)
_LIKELIHOOD_RES = [(t, re.compile(r"\b" + re.escape(t) + r"\b")) for t in LIKELIHOOD]


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def assert_no_mixing(sentence: str) -> str:
    """Raise ValueError if a sentence mixes confidence and likelihood terms.

    ICD 203 discipline: estimative language uses likelihood terms OR
    confidence levels, never both in one sentence. Every sentence the
    executive summary emits passes through this helper.
    """
    has_confidence = bool(_CONFIDENCE_RE.search(sentence))
    likelihood_terms = [t for t, rx in _LIKELIHOOD_RES if rx.search(sentence)]
    if has_confidence and likelihood_terms:
        raise ValueError(
            "ICD 203 violation: sentence mixes confidence level and likelihood "
            f"term(s) {likelihood_terms}: {sentence!r}")
    return sentence


def _likelihood_counts(artifacts: list[Artifact]) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for artifact in artifacts:
        counts[artifact.likelihood] = counts.get(artifact.likelihood, 0) + 1
    return [(t, counts[t]) for t in LIKELIHOOD if t in counts]


def _confidence_counts(entities: list[Entity]) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for entity in entities:
        counts[entity.confidence] = counts.get(entity.confidence, 0) + 1
    return [(lvl, counts[lvl]) for lvl in ("low", "medium", "high") if lvl in counts]


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _findings_rows(entities: list[Entity],
                   artifacts: list[Artifact]) -> list[tuple[str, str, str, str]]:
    """One row per entity with artifacts: claim, sources, likelihood, gaps.

    The claim's likelihood is the most conservative term among its non-error
    artifacts, matching the confidence-propagation rule (never overstate).
    """
    per_entity: dict[int, list[Artifact]] = {}
    for artifact in artifacts:
        per_entity.setdefault(artifact.entity_id, []).append(artifact)
    rows: list[tuple[str, str, str, str]] = []
    for entity in entities:
        arts = per_entity.get(entity.id, [])
        if not arts:
            continue
        available = [a for a in arts if a.likelihood != SOURCE_UNAVAILABLE]
        if available:
            index = min(LIKELIHOOD.index(a.likelihood) for a in available)
        else:
            index = LIKELIHOOD.index(SOURCE_UNAVAILABLE)
        seen: dict[str, str] = {}
        for artifact in sorted(arts, key=lambda a: a.retrieved_at):
            seen.setdefault(artifact.source, artifact.retrieved_at)
        sources = "; ".join(f"{s} ({t})" for s, t in seen.items())
        gaps = "; ".join(
            a.query for a in arts if a.likelihood == SOURCE_UNAVAILABLE) or "-"
        rows.append((
            _md_escape(f"{entity.display} ({entity.kind})"),
            _md_escape(sources),
            LIKELIHOOD[index],
            _md_escape(gaps),
        ))
    return rows


def person_redaction_map(workspace: Workspace) -> dict[str, str]:
    """Map third-party personal names to role labels (Person 1, Person 2...)."""
    mapping: dict[str, str] = {}
    persons = sorted(workspace.entities(K_PERSON), key=lambda e: e.id)
    for position, entity in enumerate(persons, start=1):
        label = f"Person {position}"
        if entity.display and entity.display not in mapping:
            mapping[entity.display] = label
        if entity.key and entity.key not in mapping:
            mapping[entity.key] = label
    return mapping


def redact_text(text: str, mapping: dict[str, str]) -> str:
    """Replace every mapped original with its role label, longest first."""
    for original in sorted(mapping, key=len, reverse=True):
        text = text.replace(original, mapping[original])
    return text


def render(workspace: Workspace, redact: bool = False) -> tuple[str, dict[str, str]]:
    """Render the workspace as markdown. Returns (text, redaction_map).

    The map is empty unless redact is True; report_cmd writes it as the
    sanitization log next to the output file.
    """
    entities = workspace.entities()
    artifacts = workspace.artifacts()
    edges = workspace.edges()
    by_id = {e.id: e for e in entities}
    stats = workspace.stats()

    lines: list[str] = []
    lines.append(f"# OSINTHound Report: {workspace.path.stem}")
    lines.append("")
    lines.append(f"Generated: {_utcnow()}")
    lines.append("")
    lines.append(f"Workspace: {workspace.path}")
    lines.append("")
    lines.append("## Executive summary")
    lines.append("")
    lines.append(assert_no_mixing(
        f"The workspace holds {stats['entities']} entities, "
        f"{stats['edges']} relationships, and {stats['artifacts']} artifacts."))
    lines.append("")
    lines.append("Likelihood scale (ICD 203): " + ", ".join(LIKELIHOOD) + ".")
    for term, count in _likelihood_counts(artifacts):
        lines.append(assert_no_mixing(
            f"Evidence for {count} findings is assessed at the {term} level."))
    for level, count in _confidence_counts(entities):
        lines.append(assert_no_mixing(
            f"{count} entities carry {level} confidence."))

    lines.append("")
    lines.append("## Findings")
    lines.append("")
    rows = _findings_rows(entities, artifacts)
    if not rows:
        lines.append("_No findings recorded yet._")
    else:
        lines.append("| Claim | Sources (retrieved) | Likelihood | Gaps |")
        lines.append("|---|---|---|---|")
        for row in rows:
            lines.append("| " + " | ".join(row) + " |")

    unavailable = [a for a in artifacts if a.likelihood == SOURCE_UNAVAILABLE]
    disconfirming = [a for a in artifacts if a.likelihood in DISCONFIRMING]
    low_confidence = [e for e in entities if e.confidence == "low"]

    lines.append("")
    lines.append("## Assumptions and gaps")
    lines.append("")
    if not unavailable and not disconfirming and not low_confidence:
        lines.append("_No open gaps or low-confidence assumptions recorded._")
    if unavailable:
        lines.append("### Source-unavailable artifacts")
        lines.append("")
        for artifact in unavailable:
            entity = by_id.get(artifact.entity_id)
            who = entity.display if entity else f"entity {artifact.entity_id}"
            lines.append(
                f"- {artifact.source} for {_md_escape(who)}: "
                f"{_md_escape(artifact.query)} (retrieved {artifact.retrieved_at})")
        lines.append("")
    if disconfirming:
        lines.append("### Disconfirming indicators")
        lines.append("")
        for artifact in disconfirming:
            entity = by_id.get(artifact.entity_id)
            who = entity.display if entity else f"entity {artifact.entity_id}"
            lines.append(
                f"- {artifact.source} for {_md_escape(who)}: "
                f"{_md_escape(artifact.query)} (retrieved {artifact.retrieved_at})")
        lines.append("")
    if low_confidence:
        lines.append("### Low-confidence entities")
        lines.append("")
        for entity in low_confidence:
            lines.append(f"- {_md_escape(entity.display)} ({entity.kind})")
        lines.append("")

    lines.append("## Artifact appendix")
    lines.append("")
    lines.append(f"Every artifact in the workspace: {len(artifacts)} total.")
    lines.append("")
    lines.append("| # | Entity | Source | URL | Query | Retrieved | Content hash |")
    lines.append("|---|---|---|---|---|---|---|")
    for artifact in artifacts:
        entity = by_id.get(artifact.entity_id)
        who = entity.display if entity else f"entity {artifact.entity_id}"
        lines.append("| " + " | ".join([
            str(artifact.id),
            _md_escape(who),
            _md_escape(artifact.source),
            _md_escape(artifact.url),
            _md_escape(artifact.query),
            artifact.retrieved_at,
            artifact.content_hash or "-",
        ]) + " |")

    text = "\n".join(lines).rstrip("\n") + "\n"
    mapping: dict[str, str] = {}
    if redact:
        mapping = person_redaction_map(workspace)
        text = redact_text(text, mapping)
    return text, mapping
