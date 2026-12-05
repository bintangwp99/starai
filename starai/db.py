from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

from .models import Finding

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "starai.db"
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    target_url TEXT, repo_path TEXT, server_host TEXT,
    modules TEXT, mode TEXT,
    consent_by TEXT, consent_at TEXT,
    status TEXT, started_at TEXT, finished_at TEXT,
    score INTEGER, summary TEXT, log TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    module TEXT, tool TEXT, rule_id TEXT, title TEXT, severity TEXT,
    location TEXT, evidence TEXT, description TEXT, remediation TEXT,
    cwe TEXT, status TEXT, ai_note TEXT
);
"""


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


_db = _conn()
_db.executescript(SCHEMA)


def now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def create_scan(req) -> int:
    with _lock:
        cur = _db.execute(
            "INSERT INTO scans(project,target_url,repo_path,server_host,modules,mode,consent_by,consent_at,status,started_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (req.project, req.target_url, req.repo_path, req.server_host, json.dumps(req.modules),
             req.mode, req.consent_by, now(), "running", now()),
        )
        _db.commit()
        return cur.lastrowid


def append_log(scan_id: int, line: str) -> None:
    stamp = datetime.now().strftime("%H:%M:%S")
    with _lock:
        _db.execute("UPDATE scans SET log = COALESCE(log,'') || ? WHERE id=?", (f"[{stamp}] {line}\n", scan_id))
        _db.commit()


def finish_scan(scan_id: int, status: str, score: int | None, summary: dict | None) -> None:
    with _lock:
        _db.execute(
            "UPDATE scans SET status=?, finished_at=?, score=?, summary=? WHERE id=?",
            (status, now(), score, json.dumps(summary or {}), scan_id),
        )
        _db.commit()


def save_findings(scan_id: int, findings: list[Finding]) -> None:
    with _lock:
        for f in findings:
            cur = _db.execute(
                "INSERT INTO findings(scan_id,module,tool,rule_id,title,severity,location,evidence,description,"
                "remediation,cwe,status,ai_note) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (scan_id, f.module, f.tool, f.rule_id, f.title, f.severity, f.location, f.evidence,
                 f.description, f.remediation, f.cwe, f.status, f.ai_note),
            )
            f.id = cur.lastrowid
        _db.commit()


def _scan_row(r: sqlite3.Row | None) -> dict | None:
    if r is None:
        return None
    d = dict(r)
    d["modules"] = json.loads(d["modules"] or "[]")
    d["summary"] = json.loads(d["summary"] or "{}")
    return d


def get_scan(scan_id: int) -> dict | None:
    with _lock:
        return _scan_row(_db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone())


def list_scans(project: str | None = None) -> list[dict]:
    with _lock:
        if project:
            rows = _db.execute("SELECT * FROM scans WHERE project=? ORDER BY id DESC", (project,)).fetchall()
        else:
            rows = _db.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    out = []
    for r in rows:
        d = _scan_row(r)
        d.pop("log", None)
        out.append(d)
    return out


def previous_score(project: str, before_id: int) -> int | None:
    with _lock:
        r = _db.execute(
            "SELECT score FROM scans WHERE project=? AND id<? AND status='done' AND score IS NOT NULL ORDER BY id DESC LIMIT 1",
            (project, before_id),
        ).fetchone()
    return r["score"] if r else None


def get_findings(scan_id: int) -> list[dict]:
    with _lock:
        rows = _db.execute("SELECT * FROM findings WHERE scan_id=? ORDER BY id", (scan_id,)).fetchall()
    return [dict(r) for r in rows]
