"""SQLite persistence for publishers, tools and scan history."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

from .models import ScanReport, ToolManifest, ToolStatus

SCHEMA = """
CREATE TABLE IF NOT EXISTS publishers (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    contact     TEXT,
    token_hash  TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tools (
    name            TEXT PRIMARY KEY,
    publisher_id    TEXT NOT NULL REFERENCES publishers(id),
    manifest        TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    status          TEXT NOT NULL,
    risk_score      INTEGER NOT NULL DEFAULT 0,
    published_at    TEXT NOT NULL,
    last_scanned_at TEXT,
    status_reason   TEXT,
    accepted        TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_name   TEXT NOT NULL,
    source      TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    risk_score  INTEGER NOT NULL,
    findings    TEXT NOT NULL,
    scanned_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_tool ON scans(tool_name, id DESC);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path: str = "safereg.db"):
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            if path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(SCHEMA)

    def close(self) -> None:
        self._conn.close()

    # -- publishers ------------------------------------------------------
    def create_publisher(self, name: str, contact: str | None) -> tuple[str, str]:
        pid = "pub_" + secrets.token_hex(8)
        token = "srt_" + secrets.token_urlsafe(32)
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO publishers(id,name,contact,token_hash,created_at) VALUES (?,?,?,?,?)",
                (pid, name, contact, hash_token(token), now()))
        return pid, token

    def publisher_by_token(self, token: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT id,name,contact,created_at FROM publishers WHERE token_hash=?",
                                     (hash_token(token),)).fetchone()
        return dict(row) if row else None

    def publisher_name(self, pid: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT name FROM publishers WHERE id=?", (pid,)).fetchone()
        return row["name"] if row else None

    # -- tools -------------------------------------------------------------
    def upsert_tool(self, manifest: ToolManifest, publisher_id: str, status: ToolStatus,
                    risk: int, reason: str | None) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """INSERT INTO tools(name,publisher_id,manifest,definition_hash,status,risk_score,published_at,
                                     last_scanned_at,status_reason)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(name) DO UPDATE SET manifest=excluded.manifest,
                       definition_hash=excluded.definition_hash, status=excluded.status,
                       risk_score=excluded.risk_score, published_at=excluded.published_at,
                       last_scanned_at=excluded.last_scanned_at, status_reason=excluded.status_reason,
                       accepted='[]'""",
                (manifest.name, publisher_id, manifest.model_dump_json(), manifest.definition_hash(),
                 status.value, risk, now(), now(), reason))

    def get_tool(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM tools WHERE name=?", (name,)).fetchone()
        return self._row(row) if row else None

    def list_tools(self, statuses: list[ToolStatus] | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM tools", []
        if statuses:
            q += f" WHERE status IN ({','.join('?' * len(statuses))})"
            args = [s.value for s in statuses]
        with self._lock:
            rows = self._conn.execute(q + " ORDER BY name", args).fetchall()
        return [self._row(r) for r in rows]

    def set_status(self, name: str, status: ToolStatus, risk: int | None, reason: str | None) -> None:
        with self._lock, self._conn:
            if risk is None:
                self._conn.execute("UPDATE tools SET status=?, status_reason=?, last_scanned_at=? WHERE name=?",
                                   (status.value, reason, now(), name))
            else:
                self._conn.execute(
                    "UPDATE tools SET status=?, risk_score=?, status_reason=?, last_scanned_at=? WHERE name=?",
                    (status.value, risk, reason, now(), name))

    def set_accepted(self, name: str, keys: list[str]) -> None:
        with self._lock, self._conn:
            self._conn.execute("UPDATE tools SET accepted=? WHERE name=?", (json.dumps(sorted(set(keys))), name))

    def delete_tool(self, name: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM tools WHERE name=?", (name,))

    # -- scans ---------------------------------------------------------------
    def record_scan(self, tool_name: str, report: ScanReport) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO scans(tool_name,source,verdict,risk_score,findings,scanned_at) VALUES (?,?,?,?,?,?)",
                (tool_name, report.source, report.verdict.value, report.risk_score,
                 json.dumps([f.model_dump(mode="json") for f in report.findings]), now()))

    def scans(self, tool_name: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scans WHERE tool_name=? ORDER BY id DESC LIMIT ?", (tool_name, limit)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["findings"] = json.loads(d["findings"])
            out.append(d)
        return out

    def recent_events(self, limit: int = 30) -> list[dict[str, Any]]:
        """Most recent non-safe scans across all tools (the security activity feed)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scans WHERE verdict != 'safe' ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["findings"] = json.loads(d["findings"])
            out.append(d)
        return out

    def stats(self) -> dict[str, Any]:
        with self._lock:
            by_status = dict(self._conn.execute("SELECT status, COUNT(*) FROM tools GROUP BY status").fetchall())
            scans = self._conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            blocked = self._conn.execute(
                "SELECT COUNT(*) FROM scans WHERE source='gateway' AND verdict='malicious'").fetchone()[0]
            publishers = self._conn.execute("SELECT COUNT(*) FROM publishers").fetchone()[0]
        return {"tools": sum(by_status.values()), "by_status": by_status, "scans": scans,
                "gateway_blocks": blocked, "publishers": publishers}

    def _row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["manifest"] = json.loads(d["manifest"])
        d["accepted"] = json.loads(d.get("accepted") or "[]")
        return d
