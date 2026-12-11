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
]


def migrate(conn):
    done = conn.execute("PRAGMA user_version").fetchone()[0]
    for number, statements in enumerate(MIGRATIONS[done:], done + 1):
        with conn:
            for sql in statements:
                conn.execute(sql)
            conn.execute(f"PRAGMA user_version = {number}")
