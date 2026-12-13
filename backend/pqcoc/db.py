"""Coordinator database (SQLite). Not trusted: everything important is sealed by the committee."""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any, Optional

from .config import DATA_DIR

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY, name TEXT, role TEXT, is_admin INTEGER,
  pw_hash TEXT, salt TEXT, public_key TEXT, cert_hash TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, username TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS drafts (
  id TEXT PRIMARY KEY, type TEXT, eid TEXT, body TEXT, creator TEXT, from_user TEXT, to_user TEXT,
  status TEXT, consents TEXT, reason TEXT, staged_file TEXT, title TEXT, created TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS items (
  eid TEXT PRIMARY KEY, title TEXT, digest TEXT, file_name TEXT, stored_path TEXT, holder TEXT,
  head TEXT, seq INTEGER, parents TEXT, created_by TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS sealed (
  idx INTEGER PRIMARY KEY, kind TEXT, record_hash TEXT UNIQUE, record TEXT, seal TEXT,
  period INTEGER, eid TEXT, event_hash TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS periods (period INTEGER PRIMARY KEY, public_key TEXT, t INTEGER, n INTEGER, started TEXT, ended TEXT);
CREATE TABLE IF NOT EXISTS anchors (idx INTEGER PRIMARY KEY, anchor TEXT, sigs TEXT, hash TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, record_hash TEXT, kind TEXT, label TEXT, attestor INTEGER,
  approve INTEGER, reason TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS paused (attestor INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS access_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, eid TEXT, username TEXT, action TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS key_backups (username TEXT PRIMARY KEY, backup TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS nodes (attestor INTEGER PRIMARY KEY, url TEXT, signer_url TEXT, host TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS pending_ops (kind TEXT PRIMARY KEY, data TEXT, status TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS item_extra (eid TEXT PRIMARY KEY, md5 TEXT, sha1 TEXT, case_id TEXT, evidence_type TEXT);
"""


class DB:
    def __init__(self, path=None):
        self.path = path or (DATA_DIR / "coordinator.db")
        self.conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.lock = threading.RLock()

    def q(self, sql: str, args: tuple = ()) -> list:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def one(self, sql: str, args: tuple = ()) -> Optional[dict]:
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql: str, args: tuple = ()) -> None:
        with self.lock:
            self.conn.execute(sql, args)


def dumps(v: Any) -> str:
    return json.dumps(v, separators=(",", ":"))


def loads(s: Optional[str]) -> Any:
    return json.loads(s) if s else None
