"""SQLite persistence for MendixScope (stdlib only)."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager

DB_PATH = os.environ.get("MENDIXSCOPE_DB", "/data/mendixscope.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    base_url  TEXT UNIQUE NOT NULL,
    label     TEXT,
    created   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id   INTEGER NOT NULL,
    base_url    TEXT NOT NULL,
    auth        TEXT,
    status      TEXT NOT NULL,             -- running | done | error
    started     REAL NOT NULL,
    finished    REAL,
    findings_n  INTEGER DEFAULT 0,
    crit_n      INTEGER DEFAULT 0,
    result_json TEXT,
    log_json    TEXT,
    FOREIGN KEY(target_id) REFERENCES targets(id)
);
"""


def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    with _conn() as c:
        c.executescript(SCHEMA)


@contextmanager
def _conn():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def upsert_target(base_url: str, label: str | None = None) -> int:
    with _conn() as c:
        cur = c.execute("SELECT id FROM targets WHERE base_url=?", (base_url,))
        row = cur.fetchone()
        if row:
            if label:
                c.execute("UPDATE targets SET label=? WHERE id=?", (label, row["id"]))
            return row["id"]
        cur = c.execute("INSERT INTO targets(base_url,label,created) VALUES(?,?,?)",
                        (base_url, label, time.time()))
        return cur.lastrowid


def create_scan(target_id: int, base_url: str, auth: str) -> int:
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO scans(target_id,base_url,auth,status,started) VALUES(?,?,?,?,?)",
            (target_id, base_url, auth, "running", time.time()))
        return cur.lastrowid


def finish_scan(scan_id: int, status: str, result: dict | None, log: list | None):
    findings = (result or {}).get("findings", []) if result else []
    crit = sum(1 for f in findings if f.get("severity") in ("critical", "high"))
    with _conn() as c:
        c.execute(
            "UPDATE scans SET status=?,finished=?,findings_n=?,crit_n=?,result_json=?,log_json=? WHERE id=?",
            (status, time.time(), len(findings), crit,
             json.dumps(result) if result else None,
             json.dumps(log) if log else None, scan_id))


def get_scan(scan_id: int) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["result"] = json.loads(d.pop("result_json")) if d.get("result_json") else None
        d["log"] = json.loads(d.pop("log_json")) if d.get("log_json") else None
        return d


def list_scans(limit: int = 200) -> list[dict]:
    with _conn() as c:
        rows = c.execute(
            "SELECT id,target_id,base_url,auth,status,started,finished,findings_n,crit_n "
            "FROM scans ORDER BY started DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def list_targets() -> list[dict]:
    with _conn() as c:
        rows = c.execute("""
            SELECT t.id, t.base_url, t.label, t.created,
                   COUNT(s.id) AS scan_count, MAX(s.started) AS last_scan,
                   COALESCE(SUM(s.crit_n),0) AS total_crit
            FROM targets t LEFT JOIN scans s ON s.target_id=t.id
            GROUP BY t.id ORDER BY last_scan DESC NULLS LAST
        """).fetchall()
        return [dict(r) for r in rows]


def delete_scan(scan_id: int):
    with _conn() as c:
        c.execute("DELETE FROM scans WHERE id=?", (scan_id,))
