#!/usr/bin/env python3
"""Tiny SQLite store for backup-check history (optional — checks work without it)."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "backup_checker.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS checks (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               source TEXT, backup TEXT, status TEXT, score INTEGER,
               created_at TEXT, checks_json TEXT)"""
    )
    conn.commit()
    return conn


def save_check(result, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO checks (source, backup, status, score, created_at, checks_json)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (result.source, result.backup, result.status, result.score,
         result.created_at,
         json.dumps([c.to_dict() for c in result.checks])),
    )
    check_id = cur.lastrowid
    conn.commit()
    conn.close()
    return check_id


def list_checks(limit=20, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, source, backup, status, score, created_at FROM checks"
        " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{"id": r[0], "source": r[1], "backup": r[2], "status": r[3],
             "score": r[4], "created_at": r[5]} for r in rows]


def get_check(check_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, source, backup, status, score, created_at, checks_json"
        " FROM checks WHERE id = ?", (check_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return {"id": row[0], "source": row[1], "backup": row[2], "status": row[3],
            "score": row[4], "created_at": row[5],
            "checks": json.loads(row[6])}
