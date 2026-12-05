"""Penyimpanan data: MySQL/MariaDB jika STARAI_DB_URL di-set (produksi), selain itu SQLite (lokal).

STARAI_DB_URL=mysql://user:password@127.0.0.1:3306/starai
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlparse

from .models import Finding

DB_URL = os.environ.get("STARAI_DB_URL", "")
DB_PATH = Path(os.environ.get("STARAI_DB_PATH") or Path(__file__).resolve().parent.parent / "data" / "starai.db")
IS_MYSQL = DB_URL.startswith("mysql://")

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL, target_url TEXT, repo_path TEXT, server_host TEXT,
    modules TEXT, mode TEXT, consent_by TEXT, consent_at TEXT, created_by TEXT,
    status TEXT, started_at TEXT, finished_at TEXT, score INTEGER, summary TEXT, log TEXT DEFAULT '', options TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL, module TEXT, tool TEXT, rule_id TEXT, title TEXT, severity TEXT,
    location TEXT, evidence TEXT, description TEXT, remediation TEXT, cwe TEXT, status TEXT, ai_note TEXT,
    impact TEXT, refs TEXT, owasp TEXT, cvss TEXT, param TEXT, steps TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, created_at TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at TEXT NOT NULL
);
"""

MYSQL_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS scans (
        id INT AUTO_INCREMENT PRIMARY KEY,
        project VARCHAR(200) NOT NULL, target_url TEXT, repo_path TEXT, server_host VARCHAR(255),
        modules VARCHAR(255), mode VARCHAR(20), consent_by VARCHAR(200), consent_at VARCHAR(25), created_by VARCHAR(64),
        status VARCHAR(20), started_at VARCHAR(25), finished_at VARCHAR(25), score INT, summary MEDIUMTEXT, log MEDIUMTEXT, options TEXT,
        INDEX idx_scans_project (project)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS findings (
        id INT AUTO_INCREMENT PRIMARY KEY,
        scan_id INT NOT NULL, module VARCHAR(20), tool VARCHAR(50), rule_id VARCHAR(255), title TEXT, severity VARCHAR(10),
        location TEXT, evidence TEXT, description TEXT, remediation TEXT, cwe VARCHAR(100), status VARCHAR(20), ai_note TEXT,
        impact TEXT, refs TEXT, owasp VARCHAR(120), cvss VARCHAR(10), param VARCHAR(255), steps TEXT,
        INDEX idx_findings_scan (scan_id),
        CONSTRAINT fk_findings_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) NOT NULL UNIQUE, pw_hash VARCHAR(255) NOT NULL, created_at VARCHAR(25)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS sessions (
        token_hash CHAR(64) PRIMARY KEY, user_id INT NOT NULL, expires_at VARCHAR(25) NOT NULL,
        CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
]


class _Store:
    """Satu koneksi bersama dilindungi lock. SQL ditulis dengan placeholder '?'."""

    def __init__(self):
        self.lock = threading.RLock()
        if IS_MYSQL:
            import pymysql

            u = urlparse(DB_URL)
            self.conn = pymysql.connect(
                host=u.hostname or "127.0.0.1", port=u.port or 3306,
                user=unquote(u.username or ""), password=unquote(u.password or ""),
                database=u.path.lstrip("/"), charset="utf8mb4", autocommit=True,
                cursorclass=pymysql.cursors.DictCursor,
            )
            for stmt in MYSQL_SCHEMA:
                self.execute(stmt)
        else:
            DB_PATH.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.conn.executescript(SQLITE_SCHEMA)
        self._migrate()

    def _cols(self, table: str) -> set[str]:
        if IS_MYSQL:
            return {r["Field"] for r in self.query(f"SHOW COLUMNS FROM {table}")}
        return {r["name"] for r in self.query(f"PRAGMA table_info({table})")}

    def _migrate(self) -> None:
        """Tambah kolom yang belum ada pada database lama."""
        wanted = {
            "scans": [("created_by", "VARCHAR(64)"), ("options", "TEXT")],
            "findings": [("impact", "TEXT"), ("refs", "TEXT"), ("owasp", "VARCHAR(120)"), ("cvss", "VARCHAR(10)"),
                         ("param", "VARCHAR(255)"), ("steps", "TEXT")],
        }
        for table, cols in wanted.items():
            have = self._cols(table)
            for name, typ in cols:
                if name not in have:
                    self.execute(f"ALTER TABLE {table} ADD COLUMN {name} {typ}")

    def _sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if IS_MYSQL else sql

    def execute(self, sql: str, params: tuple = ()) -> int:
        with self.lock:
            if IS_MYSQL:
                self.conn.ping(reconnect=True)
                with self.conn.cursor() as cur:
                    cur.execute(self._sql(sql), params)
                    return cur.lastrowid
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur.lastrowid

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self.lock:
            if IS_MYSQL:
                self.conn.ping(reconnect=True)
                with self.conn.cursor() as cur:
                    cur.execute(self._sql(sql), params)
                    return list(cur.fetchall())
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None


store = _Store()


def now() -> str:
    return datetime.now().isoformat(timespec="seconds")


# ---------- scans ----------
def create_scan(req, created_by: str = "") -> int:
    return store.execute(
        "INSERT INTO scans(project,target_url,repo_path,server_host,modules,mode,consent_by,consent_at,created_by,status,started_at,log,options)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (req.project, req.target_url, req.repo_path, req.server_host, json.dumps(req.modules),
         req.mode, req.consent_by, now(), created_by, "running", now(), "", json.dumps(req.options)),
    )


def append_log(scan_id: int, line: str) -> None:
    stamp = datetime.now().strftime("%H:%M:%S")
    concat = "CONCAT(COALESCE(log,''), ?)" if IS_MYSQL else "COALESCE(log,'') || ?"
    store.execute(f"UPDATE scans SET log = {concat} WHERE id=?", (f"[{stamp}] {line}\n", scan_id))


def finish_scan(scan_id: int, status: str, score: int | None, summary: dict | None) -> None:
    store.execute("UPDATE scans SET status=?, finished_at=?, score=?, summary=? WHERE id=?",
                  (status, now(), score, json.dumps(summary or {}), scan_id))


def fail_running_scans() -> None:
    """Scan yang masih 'running' saat server start pasti terputus (restart/deploy)."""
    store.execute("UPDATE scans SET status='failed', finished_at=? WHERE status='running'", (now(),))


def save_findings(scan_id: int, findings: list[Finding]) -> None:
    with store.lock:
        for f in findings:
            f.id = store.execute(
                "INSERT INTO findings(scan_id,module,tool,rule_id,title,severity,location,evidence,description,"
                "remediation,cwe,status,ai_note,impact,refs,owasp,cvss,param,steps) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (scan_id, f.module, f.tool[:50], f.rule_id[:255], f.title, f.severity, f.location, f.evidence,
                 f.description, f.remediation, f.cwe[:100], f.status, f.ai_note, f.impact, f.references, f.owasp[:120],
                 f.cvss[:10], f.param[:255], f.steps),
            )


def _scan_row(d: dict | None) -> dict | None:
    if d is None:
        return None
    d = dict(d)
    d["modules"] = json.loads(d["modules"] or "[]")
    d["summary"] = json.loads(d["summary"] or "{}")
    d["options"] = json.loads(d.get("options") or "{}")
    return d


def get_scan(scan_id: int) -> dict | None:
    return _scan_row(store.one("SELECT * FROM scans WHERE id=?", (scan_id,)))


def list_scans(project: str | None = None) -> list[dict]:
    cols = ("id,project,target_url,repo_path,server_host,modules,mode,consent_by,consent_at,created_by,status,started_at,"
            "finished_at,score,summary,options")
    if project:
        rows = store.query(f"SELECT {cols} FROM scans WHERE project=? ORDER BY id DESC", (project,))
    else:
        rows = store.query(f"SELECT {cols} FROM scans ORDER BY id DESC")
    return [_scan_row(r) for r in rows]


def previous_score(project: str, before_id: int) -> int | None:
    r = store.one("SELECT score FROM scans WHERE project=? AND id<? AND status='done' AND score IS NOT NULL ORDER BY id DESC LIMIT 1",
                  (project, before_id))
    return r["score"] if r else None


def _finding_row(d: dict) -> dict:
    d = dict(d)
    d["references"] = d.pop("refs", "") or ""
    for k in ("impact", "owasp", "cvss", "param", "steps"):
        d[k] = d.get(k) or ""
    return d


def get_findings(scan_id: int) -> list[dict]:
    return [_finding_row(r) for r in store.query("SELECT * FROM findings WHERE scan_id=? ORDER BY id", (scan_id,))]


def get_finding(finding_id: int) -> dict | None:
    r = store.one("SELECT * FROM findings WHERE id=?", (finding_id,))
    return _finding_row(r) if r else None


def set_finding_status(finding_id: int, status: str, note: str) -> None:
    store.execute("UPDATE findings SET status=?, ai_note=? WHERE id=?", (status, note, finding_id))


def update_summary(scan_id: int, score: int, summary: dict) -> None:
    store.execute("UPDATE scans SET score=?, summary=? WHERE id=?", (score, json.dumps(summary), scan_id))


def delete_scan(scan_id: int) -> None:
    store.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
    store.execute("DELETE FROM scans WHERE id=?", (scan_id,))


# ---------- users & sessions ----------
def count_users() -> int:
    return store.one("SELECT COUNT(*) AS n FROM users")["n"]


def get_user(username: str) -> dict | None:
    return store.one("SELECT * FROM users WHERE username=?", (username,))


def upsert_user(username: str, pw_hash: str) -> None:
    if get_user(username):
        store.execute("UPDATE users SET pw_hash=? WHERE username=?", (pw_hash, username))
        store.execute("DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)", (username,))
    else:
        store.execute("INSERT INTO users(username,pw_hash,created_at) VALUES (?,?,?)", (username, pw_hash, now()))


def create_session(token_hash: str, user_id: int, expires_at: str) -> None:
    store.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES (?,?,?)", (token_hash, user_id, expires_at))


def session_user(token_hash: str) -> dict | None:
    return store.one("SELECT u.id, u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?",
                     (token_hash, now()))


def delete_session(token_hash: str) -> None:
    store.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
    store.execute("DELETE FROM sessions WHERE expires_at<?", (now(),))
