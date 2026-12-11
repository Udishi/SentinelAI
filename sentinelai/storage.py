"""SQLite storage. All queries are parameterized and go through one lock."""

from __future__ import annotations

import json
import sqlite3
import threading
from .migrations import migrate
from typing import Dict, List

from .models import Alert


class Storage:
    def __init__(self, path: str = ":memory:") -> None:
        # The HTTP server handles each request in its own thread, so the
        # connection must be shareable. One lock makes sure only one thread uses it at a time.
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        # Public alias so other modules (such as incidents) can share the same lock.
        self.lock = self._lock
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                event_json TEXT NOT NULL,
                triage_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"""
        )
        self.conn.commit()
        migrate(self.conn)

    def save_event(self, event: dict) -> int:
        with self._lock, self.conn:
            return self.conn.execute(
                "INSERT INTO events (event_type, src_ip, at, event_json) VALUES (?, ?, ?, ?)",
                (event["event_type"], event.get("src_ip"), event["timestamp"], json.dumps(event)),
            ).lastrowid

    def save_alert(self, alert: Alert) -> Alert:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO alerts (rule_id, title, severity, event_json, triage_json, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    alert.rule_id,
                    alert.title,
                    alert.severity,
                    json.dumps(alert.event),
                    json.dumps(alert.triage),
                    alert.created_at,
                ),
            )
            self.conn.commit()
        alert.id = cur.lastrowid
        return alert

    def list_alerts(self, limit: int = 100) -> List[Alert]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def get_alerts(self, ids: List[int]) -> Dict[int, Alert]:
        """Fetch several alerts by id in one query. Missing ids are simply absent."""
        clean = [int(i) for i in ids]
        if not clean:
            return {}
        placeholders = ",".join("?" * len(clean))
        with self._lock:
            rows = self.conn.execute(
                f"SELECT * FROM alerts WHERE id IN ({placeholders})", clean
            ).fetchall()
        alerts = [self._row_to_alert(r) for r in rows]
        return {a.id: a for a in alerts}

    @staticmethod
    def _row_to_alert(r: sqlite3.Row) -> Alert:
        return Alert(
            id=r["id"],
            rule_id=r["rule_id"],
            title=r["title"],
            severity=r["severity"],
            event=json.loads(r["event_json"]),
            triage=json.loads(r["triage_json"]),
            created_at=r["created_at"],
        )
