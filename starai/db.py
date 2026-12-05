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
    status TEXT, started_at TEXT, finished_at TEXT, score INTEGER, summary TEXT, log TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL, module TEXT, tool TEXT, rule_id TEXT, title TEXT, severity TEXT,
    location TEXT, evidence TEXT, description TEXT, remediation TEXT, cwe TEXT, status TEXT, ai_note TEXT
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
        status VARCHAR(20), started_at VARCHAR(25), finished_at VARCHAR(25), score INT, summary MEDIUMTEXT, log MEDIUMTEXT,
        INDEX idx_scans_project (project)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS findings (
        id INT AUTO_INCREMENT PRIMARY KEY,
        scan_id INT NOT NULL, module VARCHAR(20), tool VARCHAR(50), rule_id VARCHAR(255), title TEXT, severity VARCHAR(10),
        location TEXT, evidence TEXT, description TEXT, remediation TEXT, cwe VARCHAR(100), status VARCHAR(20), ai_note TEXT,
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

    def _migrate(self) -> None:
        """Tambah kolom yang belum ada pada database lama."""
        if IS_MYSQL:
            cols = {r["Field"] for r in self.query("SHOW COLUMNS FROM scans")}
        else:
            cols = {r["name"] for r in self.query("PRAGMA table_info(scans)")}
        if "created_by" not in cols:
            self.execute("ALTER TABLE scans ADD COLUMN created_by VARCHAR(64)")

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
        "INSERT INTO scans(project,target_url,repo_path,server_host,modules,mode,consent_by,consent_at,created_by,status,started_at,log)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (req.project, req.target_url, req.repo_path, req.server_host, json.dumps(req.modules),
         req.mode, req.consent_by, now(), created_by, "running", now(), ""),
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
                "remediation,cwe,status,ai_note) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (scan_id, f.module, f.tool, f.rule_id, f.title, f.severity, f.location, f.evidence,
                 f.description, f.remediation, f.cwe, f.status, f.ai_note),
            )


def _scan_row(d: dict | None) -> dict | None:
    if d is None:
        return None
    d = dict(d)
    d["modules"] = json.loads(d["modules"] or "[]")
    d["summary"] = json.loads(d["summary"] or "{}")
    return d


def get_scan(scan_id: int) -> dict | None:
    return _scan_row(store.one("SELECT * FROM scans WHERE id=?", (scan_id,)))


def list_scans(project: str | None = None) -> list[dict]:
    cols = "id,project,target_url,repo_path,server_host,modules,mode,consent_by,consent_at,created_by,status,started_at,finished_at,score,summary"
    if project:
        rows = store.query(f"SELECT {cols} FROM scans WHERE project=? ORDER BY id DESC", (project,))
    else:
        rows = store.query(f"SELECT {cols} FROM scans ORDER BY id DESC")
    return [_scan_row(r) for r in rows]


def previous_score(project: str, before_id: int) -> int | None:
    r = store.one("SELECT score FROM scans WHERE project=? AND id<? AND status='done' AND score IS NOT NULL ORDER BY id DESC LIMIT 1",
                  (project, before_id))
    return r["score"] if r else None


def get_findings(scan_id: int) -> list[dict]:
    return store.query("SELECT * FROM findings WHERE scan_id=? ORDER BY id", (scan_id,))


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
