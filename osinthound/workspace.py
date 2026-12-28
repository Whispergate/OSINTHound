"""Workspace storage: one SQLite database per collection case.

The store enforces the artifact invariants; writes
that violate them raise WorkspaceError rather than passing silently:

- no artifact without source, url, query, and retrieval timestamp
- no edge without evidence text
- entities dedupe on (kind, key)
"""

from __future__ import annotations

import datetime as _dt
import pathlib
import sqlite3

from osinthound.models import (
    Artifact, Edge, Entity, Run, check_likelihood, check_reliability,
    normalize_key,
)

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(
    key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entities(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    display TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'low',
    attrs TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(kind, key));
CREATE TABLE IF NOT EXISTS edges(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id INTEGER NOT NULL REFERENCES entities(id),
    dst_id INTEGER NOT NULL REFERENCES entities(id),
    kind TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'low',
    evidence TEXT NOT NULL,
    likelihood TEXT NOT NULL DEFAULT 'roughly-even',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(src_id, dst_id, kind));
CREATE TABLE IF NOT EXISTS artifacts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL REFERENCES entities(id),
    source TEXT NOT NULL,
    url TEXT NOT NULL,
    query TEXT NOT NULL,
    retrieved_at TEXT NOT NULL,
    content_hash TEXT NOT NULL DEFAULT '',
    likelihood TEXT NOT NULL DEFAULT 'roughly-even',
    reliability TEXT NOT NULL DEFAULT 'C2',
    tags TEXT NOT NULL DEFAULT '[]',
    raw TEXT NOT NULL DEFAULT '{}',
    screenshot_path TEXT NOT NULL DEFAULT '',
    run_id INTEGER);
CREATE TABLE IF NOT EXISTS runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collector TEXT NOT NULL,
    args TEXT NOT NULL,
    initiator TEXT NOT NULL DEFAULT 'human',
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT '',
    ok INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS idx_artifacts_entity ON artifacts(entity_id);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_id);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_id);
"""


class WorkspaceError(RuntimeError):
    pass


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


class Workspace:
    def __init__(self, path: str | pathlib.Path):
        self.path = pathlib.Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)",
            (str(SCHEMA_VERSION),))
        self.conn.commit()

    # -- lifecycle ---------------------------------------------------------
    @classmethod
    def init(cls, name: str, root: str | pathlib.Path | None = None,
             authorized_note: str = "") -> "Workspace":
        from osinthound import config as cfg
        root = pathlib.Path(root) if root else cfg.workspace_root()
        path = root / f"{name}.sqlite3"
        if path.exists():
            raise WorkspaceError(f"workspace already exists: {path}")
        ws = cls(path)
        ws.conn.execute(
            "INSERT INTO meta(key, value) VALUES('case_note', ?)",
            (authorized_note,))
        ws.conn.commit()
        return ws

    @classmethod
    def active_path(cls, root: str | pathlib.Path | None = None) -> pathlib.Path:
        from osinthound import config as cfg
        marker = (cfg.home_dir() / "active_workspace")
        if marker.is_file():
            name = marker.read_text(encoding="utf-8").strip()
            root = pathlib.Path(root) if root else cfg.workspace_root()
            return root / f"{name}.sqlite3"
        raise WorkspaceError(
            "no active workspace; run 'osinthound workspace use <name>'")

    @classmethod
    def use(cls, name: str, root: str | pathlib.Path | None = None) -> "Workspace":
        from osinthound import config as cfg
        root = pathlib.Path(root) if root else cfg.workspace_root()
        path = root / f"{name}.sqlite3"
        if not path.exists():
            raise WorkspaceError(f"workspace not found: {path}")
        marker = cfg.home_dir() / "active_workspace"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(name, encoding="utf-8")
        return cls(path)

    def close(self) -> None:
        self.conn.close()

    # -- entities ----------------------------------------------------------
    def get_entity(self, kind: str, key: str) -> Entity | None:
        key = normalize_key(kind, key)
        row = self.conn.execute(
            "SELECT * FROM entities WHERE kind = ? AND key = ?",
            (kind, key)).fetchone()
        return Entity.from_row(dict(row)) if row else None

    def upsert_entity(self, kind: str, key: str, display: str,
                      confidence: str = "low",
                      attrs: dict | None = None) -> Entity:
        key = normalize_key(kind, key)
        now = _utcnow()
        cur = self.conn.execute(
            "INSERT INTO entities(kind, key, display, confidence, attrs,"
            " first_seen, last_seen) VALUES(?,?,?,?,?,?,?)"
            " ON CONFLICT(kind, key) DO UPDATE SET"
            " display=excluded.display, confidence=excluded.confidence,"
            " attrs=excluded.attrs, last_seen=excluded.last_seen",
            (kind, key, display or key, confidence,
             Entity(0, kind, key, display, confidence, attrs or {}).to_row()["attrs"],
             now, now))
        self.conn.commit()
        return self.get_entity(kind, key)  # type: ignore[return-value]

    def entities(self, kind: str | None = None) -> list[Entity]:
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM entities WHERE kind = ? ORDER BY key", (kind,))
        else:
            rows = self.conn.execute("SELECT * FROM entities ORDER BY kind, key")
        return [Entity.from_row(dict(r)) for r in rows]

    # -- edges -------------------------------------------------------------
    def add_edge(self, src_id: int, dst_id: int, kind: str, evidence: str,
                 confidence: str = "low",
                 likelihood: str = "roughly-even") -> Edge:
        if not evidence:
            raise WorkspaceError(
                f"edge {kind} needs evidence text; no edge without evidence")
        check_likelihood(likelihood)
        now = _utcnow()
        cur = self.conn.execute(
            "INSERT INTO edges(src_id, dst_id, kind, confidence, evidence,"
            " likelihood, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?)"
            " ON CONFLICT(src_id, dst_id, kind) DO UPDATE SET"
            " evidence=excluded.evidence, confidence=excluded.confidence,"
            " likelihood=excluded.likelihood, last_seen=excluded.last_seen",
            (src_id, dst_id, kind, confidence, evidence, likelihood, now, now))
        self.conn.commit()
        row = self.conn.execute(
            "SELECT * FROM edges WHERE src_id=? AND dst_id=? AND kind=?",
            (src_id, dst_id, kind)).fetchone()
        return Edge.from_row(dict(row))

    def edges(self) -> list[Edge]:
        rows = self.conn.execute("SELECT * FROM edges ORDER BY id")
        return [Edge.from_row(dict(r)) for r in rows]

    # -- artifacts ---------------------------------------------------------
    def add_artifact(self, entity_id: int, source: str, url: str, query: str,
                     likelihood: str = "roughly-even",
                     reliability: str = "C2", tags: list[str] | None = None,
                     raw: dict | None = None, content_hash: str = "",
                     screenshot_path: str = "",
                     run_id: int | None = None) -> Artifact:
        if not source or not query:
            raise WorkspaceError(
                "artifact needs source and query; no artifact without provenance")
        if not url:
            raise WorkspaceError(
                "artifact needs a source url (use the query URL or file path)")
        check_likelihood(likelihood)
        check_reliability(reliability)
        cur = self.conn.execute(
            "INSERT INTO artifacts(entity_id, source, url, query, retrieved_at,"
            " content_hash, likelihood, reliability, tags, raw,"
            " screenshot_path, run_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (entity_id, source, url, query, _utcnow(), content_hash,
             likelihood, reliability,
             Artifact(0, entity_id, source, url, query, "", tags=tags or [],
                      raw=raw or {}).to_row()["tags"],
             Artifact(0, entity_id, source, url, query, "", raw=raw or {}).to_row()["raw"],
             screenshot_path, run_id))
        self.conn.commit()
        row = self.conn.execute(
            "SELECT * FROM artifacts WHERE id=?", (cur.lastrowid,)).fetchone()
        return Artifact.from_row(dict(row))

    def artifacts(self, entity_id: int | None = None) -> list[Artifact]:
        if entity_id is not None:
            rows = self.conn.execute(
                "SELECT * FROM artifacts WHERE entity_id=? ORDER BY id",
                (entity_id,))
        else:
            rows = self.conn.execute("SELECT * FROM artifacts ORDER BY id")
        return [Artifact.from_row(dict(r)) for r in rows]

    # -- runs --------------------------------------------------------------
    def record_run(self, collector: str, args: str,
                   initiator: str = "human") -> int:
        cur = self.conn.execute(
            "INSERT INTO runs(collector, args, initiator, started_at)"
            " VALUES(?,?,?,?)", (collector, args, initiator, _utcnow()))
        self.conn.commit()
        return int(cur.lastrowid)

    def finish_run(self, run_id: int, ok: bool = True) -> None:
        self.conn.execute(
            "UPDATE runs SET finished_at=?, ok=? WHERE id=?",
            (_utcnow(), 1 if ok else 0, run_id))
        self.conn.commit()

    # -- stats -------------------------------------------------------------
    def stats(self) -> dict[str, int]:
        def count(sql: str) -> int:
            return int(self.conn.execute(sql).fetchone()[0])
        return {
            "entities": count("SELECT COUNT(*) FROM entities"),
            "edges": count("SELECT COUNT(*) FROM edges"),
            "artifacts": count("SELECT COUNT(*) FROM artifacts"),
            "runs": count("SELECT COUNT(*) FROM runs"),
        }
