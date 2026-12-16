"""SQLite run store. Findings are kept as contract-v1 JSON; the contract holds no secret values."""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime

from crashlab.findings import Finding
from crashlab.graph import Graph

SCHEMA_VERSION = 1  # bump when a table changes; no migrations yet (shortcut: re-scan)
_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, repo TEXT NOT NULL, created TEXT NOT NULL, errors TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
  run_id TEXT NOT NULL REFERENCES runs(id), seq INTEGER NOT NULL, json TEXT NOT NULL, PRIMARY KEY (run_id, seq));
CREATE TABLE IF NOT EXISTS graphs (run_id TEXT PRIMARY KEY REFERENCES runs(id), json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS analyses (
  run_id TEXT NOT NULL REFERENCES runs(id), engine TEXT NOT NULL, json TEXT NOT NULL, PRIMARY KEY (run_id, engine));
"""


def connect(path: str = ":memory:") -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=15)
    db.executescript(_SCHEMA)
    if db.execute("PRAGMA user_version").fetchone()[0] == 0:
        db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    return db


def save_run(db: sqlite3.Connection, repo: str, findings: list[Finding], errors: dict[str, str] | None = None,
             graph: Graph | None = None, analyses: dict | None = None) -> str:
    run_id = uuid.uuid4().hex
    with db:
        db.execute("INSERT INTO runs VALUES (?,?,?,?)",
                   (run_id, repo, datetime.now(UTC).isoformat(), json.dumps(errors or {})))
        db.executemany("INSERT INTO findings VALUES (?,?,?)",
                       [(run_id, i, f.model_dump_json()) for i, f in enumerate(findings)])
        if graph is not None:
            db.execute("INSERT INTO graphs VALUES (?,?)", (run_id, graph.model_dump_json()))
        db.executemany("INSERT INTO analyses VALUES (?,?,?)",
                       [(run_id, k, v.model_dump_json()) for k, v in (analyses or {}).items()])
    return run_id


def load_graph(db: sqlite3.Connection, run_id: str) -> Graph:
    row = db.execute("SELECT json FROM graphs WHERE run_id=?", (run_id,)).fetchone()
    if row is None:  # unknown run, or a run saved before graphs were stored
        raise KeyError(run_id)
    return Graph.model_validate_json(row[0])


def load_run(db: sqlite3.Connection, run_id: str) -> tuple[list[Finding], dict[str, str]]:
    row = db.execute("SELECT errors FROM runs WHERE id=?", (run_id,)).fetchone()
    if row is None:
        raise KeyError(run_id)
    rows = db.execute("SELECT json FROM findings WHERE run_id=? ORDER BY seq", (run_id,))
    return [Finding.model_validate_json(r[0]) for r in rows], json.loads(row[0])


def load_analyses(db: sqlite3.Connection, run_id: str) -> dict[str, dict]:
    """Stored engine results as plain dicts (engine name -> Result JSON); empty for older runs."""
    rows = db.execute("SELECT engine, json FROM analyses WHERE run_id=? ORDER BY engine", (run_id,))
    return {e: json.loads(j) for e, j in rows}
