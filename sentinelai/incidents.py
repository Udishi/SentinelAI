"""Centralised incident management.

An incident is a case that groups related alerts so an analyst works on one
item instead of hundreds of separate alerts.

Design decisions:
* Grouping is by entity: alerts that share a source IP (or, failing that, a
  username) join the same ACTIVE incident. Once an incident is resolved or
  closed, new alerts start a new one, so old cases are never silently reopened.
* Status changes follow an explicit transition table. Invalid moves raise an
  error instead of being accepted, so the workflow can be trusted.
* Every change (creation, alert added, status change, assignment, note) is
  written to an append-only timeline with the actor who made it. This is the
  audit trail.
* Severity on an incident is the highest severity of its alerts. It only goes up.
* All database work happens under the storage lock, so concurrent API and
  pipeline calls cannot corrupt the tables.
"""

from __future__ import annotations

from datetime import datetime, timezone
import sqlite3
from typing import Any, Dict, List, Optional

from .governance import DISPOSITIONS, require_human_actor
from .models import SEVERITIES, Alert
from .storage import Storage

STATUSES = ("open", "investigating", "contained", "resolved", "closed")
ACTIVE_STATUSES = ("open", "investigating", "contained")

# Allowed status moves. Anything not listed is rejected.
TRANSITIONS: Dict[str, frozenset] = {
    "open": frozenset({"investigating", "closed"}),
    "investigating": frozenset({"contained", "resolved"}),
    "contained": frozenset({"investigating", "resolved"}),
    "resolved": frozenset({"open", "closed"}),  # reopening is allowed
    "closed": frozenset(),                       # terminal
}

MAX_TEXT = 2000
MAX_NAME = 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    entity_key TEXT,
    assignee TEXT,
    created_at TEXT NOT NULL,
    disposition TEXT NOT NULL DEFAULT 'undetermined',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    alert_id INTEGER NOT NULL UNIQUE REFERENCES alerts(id),
    PRIMARY KEY (incident_id, alert_id)
);
CREATE TABLE IF NOT EXISTS incident_timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_entity ON incidents(entity_key, status);
"""

_SELECT = """
SELECT i.id, i.title, i.status, i.severity, i.entity_key, i.assignee, i.disposition,
       i.created_at, i.updated_at,
       (SELECT COUNT(*) FROM incident_alerts a WHERE a.incident_id = i.id) AS alert_count
FROM incidents i
"""


class IncidentError(ValueError):
    """Raised for invalid input, unknown incidents and forbidden transitions."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def entity_key(alert: Alert) -> Optional[str]:
    """The thing an alert is about. Source IP first, then username."""
    if alert.event.get("src_ip"):
        return f"ip:{alert.event['src_ip']}"
    if alert.event.get("user"):
        return f"user:{alert.event['user']}"
    return None


def _clean(value: Any, limit: int, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IncidentError(f"{label} is required")
    return value.strip()[:limit]


class IncidentManager:
    def __init__(self, storage: Storage) -> None:
        self._conn = storage.conn
        self._lock = storage.lock
        with self._lock:
            self._conn.executescript(SCHEMA)

    # ------------------------------------------------------------ grouping

    def attach(self, alert: Alert) -> int:
        """Add a saved alert to an active incident for its entity, or open a new one.
        Returns the incident id."""
        if alert.id is None:
            raise IncidentError("alert must be saved before it can be attached")
        key = entity_key(alert)
        now = _now()
        with self._lock:
            existing = None
            if key is not None:
                existing = self._conn.execute(
                    "SELECT id, severity FROM incidents WHERE entity_key = ? AND status IN (?, ?, ?)"
                    " ORDER BY id DESC LIMIT 1",
                    (key, *ACTIVE_STATUSES),
                ).fetchone()
            if existing is None:
                cur = self._conn.execute(
                    "INSERT INTO incidents (title, status, severity, entity_key, assignee,"
                    " created_at, updated_at) VALUES (?, 'open', ?, ?, NULL, ?, ?)",
                    (alert.title, alert.severity, key, now, now),
                )
                incident_id = cur.lastrowid
                self._log(incident_id, "system", "created", f"opened from {alert.rule_id}", now)
            else:
                incident_id = existing["id"]
                if SEVERITIES.index(alert.severity) > SEVERITIES.index(existing["severity"]):
                    self._conn.execute(
                        "UPDATE incidents SET severity = ? WHERE id = ?",
                        (alert.severity, incident_id),
                    )
                    self._log(incident_id, "system", "severity_raised", alert.severity, now)
            try:
                self._conn.execute(
                    "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
                    (incident_id, alert.id),
                )
            except sqlite3.IntegrityError as exc:  # alert already attached to an incident
                self._conn.rollback()
                raise IncidentError(f"alert {alert.id} is already attached") from exc
            self._conn.execute(
                "UPDATE incidents SET updated_at = ? WHERE id = ?", (now, incident_id)
            )
            self._log(incident_id, "system", "alert_added", f"alert {alert.id} ({alert.rule_id})", now)
            self._conn.commit()
        return incident_id

    # ------------------------------------------------------------ workflow

    def set_status(self, incident_id: int, new_status: str, actor: str) -> Dict[str, Any]:
        require_human_actor(actor)
        if new_status not in STATUSES:
            raise IncidentError(f"unknown status: {new_status}")
        actor = _clean(actor, MAX_NAME, "actor")
        now = _now()
        with self._lock:
            current = self._require(incident_id)["status"]
            if new_status not in TRANSITIONS[current]:
                raise IncidentError(f"cannot move from '{current}' to '{new_status}'")
            self._conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
                (new_status, now, incident_id),
            )
            self._log(incident_id, actor, "status_changed", f"{current} -> {new_status}", now)
            self._conn.commit()
        return self.get(incident_id)["incident"]

    def assign(self, incident_id: int, assignee: str, actor: str) -> Dict[str, Any]:
        require_human_actor(actor)
        assignee = _clean(assignee, MAX_NAME, "assignee")
        actor = _clean(actor, MAX_NAME, "actor")
        now = _now()
        with self._lock:
            self._require(incident_id)
            self._conn.execute(
                "UPDATE incidents SET assignee = ?, updated_at = ? WHERE id = ?",
                (assignee, now, incident_id),
            )
            self._log(incident_id, actor, "assigned", assignee, now)
            self._conn.commit()
        return self.get(incident_id)["incident"]

    def add_note(self, incident_id: int, text: str, actor: str) -> None:
        require_human_actor(actor)
        text = _clean(text, MAX_TEXT, "note")
        actor = _clean(actor, MAX_NAME, "actor")
        now = _now()
        with self._lock:
            self._require(incident_id)
            self._log(incident_id, actor, "note", text, now)
            self._conn.commit()

    def set_disposition(self, incident_id: int, disposition: str, actor: str) -> Dict[str, Any]:
        """Record the analyst's final judgement. Software can never do this."""
        require_human_actor(actor)
        if disposition not in DISPOSITIONS:
            raise IncidentError(f"unknown disposition: {disposition}")
        actor = _clean(actor, MAX_NAME, "actor")
        now = _now()
        with self._lock:
            current = self._require(incident_id)["disposition"]
            self._conn.execute(
                "UPDATE incidents SET disposition = ?, updated_at = ? WHERE id = ?",
                (disposition, now, incident_id),
            )
            self._log(incident_id, actor, "disposition_set", f"{current} -> {disposition}", now)
            self._conn.commit()
        return self.get(incident_id)["incident"]

    # ------------------------------------------------------------ queries

    def get(self, incident_id: int) -> Dict[str, Any]:
        with self._lock:
            incident = self._require(incident_id)
            alert_ids = [
                r["alert_id"]
                for r in self._conn.execute(
                    "SELECT alert_id FROM incident_alerts WHERE incident_id = ? ORDER BY alert_id",
                    (incident_id,),
                )
            ]
            timeline = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT at, actor, action, detail FROM incident_timeline"
                    " WHERE incident_id = ? ORDER BY id",
                    (incident_id,),
                )
            ]
        return {"incident": incident, "alert_ids": alert_ids, "timeline": timeline}

    def list(self, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        if status is not None and status not in STATUSES:
            raise IncidentError(f"unknown status filter: {status}")
        limit = max(1, min(int(limit), 500))
        with self._lock:
            if status is None:
                rows = self._conn.execute(_SELECT + " ORDER BY i.id DESC LIMIT ?", (limit,))
            else:
                rows = self._conn.execute(
                    _SELECT + " WHERE i.status = ? ORDER BY i.id DESC LIMIT ?", (status, limit)
                )
            return [dict(r) for r in rows.fetchall()]

    # ------------------------------------------------------------ helpers

    def _require(self, incident_id: int) -> Dict[str, Any]:
        """Return one incident row. Caller must already hold the lock."""
        row = self._conn.execute(_SELECT + " WHERE i.id = ?", (incident_id,)).fetchone()
        if row is None:
            raise IncidentError(f"incident {incident_id} not found")
        return dict(row)

    def _log(self, incident_id: int, actor: str, action: str, detail: str, at: str) -> None:
        """Append a timeline entry. Caller must already hold the lock and commit."""
        self._conn.execute(
            "INSERT INTO incident_timeline (incident_id, at, actor, action, detail)"
            " VALUES (?, ?, ?, ?, ?)",
            (incident_id, at, actor, action, detail),
        )
