"""Numbered database migrations, tracked with SQLite's user_version."""

MIGRATIONS = [
    ["""CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL,
        src_ip TEXT, at TEXT NOT NULL, event_json TEXT NOT NULL)""",
     "CREATE INDEX events_source ON events (src_ip, event_type)"],
    ["""CREATE TABLE feedback (id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER NOT NULL,
        verdict TEXT NOT NULL, analyst TEXT NOT NULL, at TEXT NOT NULL)"""],
    ["""CREATE TABLE rule_versions (id INTEGER PRIMARY KEY AUTOINCREMENT, threshold INTEGER NOT NULL,
        window INTEGER NOT NULL, approved_by TEXT NOT NULL, at TEXT NOT NULL, report TEXT NOT NULL)"""],
    ["""CREATE TABLE relation_reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, edge_key TEXT NOT NULL,
        verdict TEXT NOT NULL, analyst TEXT NOT NULL, at TEXT NOT NULL)"""],
    ["""CREATE TABLE organizations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL)""",
     """CREATE TABLE memberships (organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        username TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('owner', 'analyst', 'viewer')),
        PRIMARY KEY (organization_id, username))""",
     """CREATE TABLE assets (id INTEGER PRIMARY KEY AUTOINCREMENT,
        organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        domain TEXT NOT NULL, display_name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
        verification_status TEXT NOT NULL DEFAULT 'pending', verification_method TEXT NOT NULL,
        verification_token TEXT NOT NULL, verified_until TEXT, monitoring_enabled INTEGER NOT NULL DEFAULT 0,
        scan_frequency_minutes INTEGER NOT NULL DEFAULT 1440, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        last_scanned_at TEXT, UNIQUE (organization_id, domain))""",
     """CREATE TABLE scan_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL,
        asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE, status TEXT NOT NULL,
        started_at TEXT NOT NULL, finished_at TEXT, error TEXT, score INTEGER)""",
     """CREATE TABLE scan_schedules (asset_id INTEGER PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
        organization_id INTEGER NOT NULL, next_run_at TEXT NOT NULL, paused INTEGER NOT NULL DEFAULT 0,
        retry_count INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL)""",
     """CREATE TABLE security_findings (id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL,
        asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
        scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL, check_name TEXT NOT NULL, title TEXT NOT NULL,
        description TEXT NOT NULL, severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
        confidence TEXT NOT NULL, evidence_json TEXT NOT NULL, remediation_guidance TEXT NOT NULL,
        first_detected_at TEXT NOT NULL, last_detected_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'OPEN',
        resolved_at TEXT)""",
     """CREATE TABLE security_baselines (id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL,
        asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE, version INTEGER NOT NULL,
        observed_json TEXT NOT NULL, approved_by TEXT NOT NULL, approved_at TEXT NOT NULL, UNIQUE (asset_id, version))""",
     """CREATE TABLE configuration_changes (id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL,
        asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
        baseline_id INTEGER REFERENCES security_baselines(id), check_name TEXT NOT NULL, previous_value TEXT,
        current_value TEXT, change_type TEXT NOT NULL, severity TEXT NOT NULL, detected_at TEXT NOT NULL,
        related_finding_id INTEGER REFERENCES security_findings(id) ON DELETE SET NULL)""",
     """CREATE TABLE notifications (id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL,
        kind TEXT NOT NULL, dedupe_key TEXT NOT NULL, message TEXT NOT NULL, channel TEXT NOT NULL,
        status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, acknowledged_at TEXT,
        UNIQUE (organization_id, dedupe_key, channel))""",
     """CREATE TABLE remediation_tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL,
        finding_id INTEGER NOT NULL REFERENCES security_findings(id) ON DELETE CASCADE, assignee TEXT,
        priority TEXT NOT NULL, status TEXT NOT NULL, due_at TEXT, notes TEXT, resolution_evidence TEXT,
        created_at TEXT NOT NULL, resolved_at TEXT)""",
     """CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL,
        actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, at TEXT NOT NULL)""",
     "CREATE INDEX findings_lookup ON security_findings (organization_id, asset_id, status)",
     "CREATE INDEX runs_lookup ON scan_runs (asset_id, started_at)",
     "CREATE INDEX audit_lookup ON audit_logs (organization_id, at)"],
    ["ALTER TABLE scan_runs ADD COLUMN result_json TEXT",
     """CREATE TABLE investigation_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL,
        question TEXT NOT NULL, mode TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', answer_json TEXT NOT NULL,
        analyst TEXT NOT NULL, created_at TEXT NOT NULL, rating TEXT)""",
     "CREATE INDEX investigation_lookup ON investigation_messages (incident_id, id)"],
]


def migrate(conn):
    conn.execute("PRAGMA foreign_keys = ON")
    done = conn.execute("PRAGMA user_version").fetchone()[0]
    for number, statements in enumerate(MIGRATIONS[done:], done + 1):
        with conn:
            for sql in statements:
                conn.execute(sql)
            conn.execute(f"PRAGMA user_version = {number}")
