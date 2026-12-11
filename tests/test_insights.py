import sqlite3, tempfile, unittest
from pathlib import Path

from sentinelai.insights import add_feedback, explain_alert, feedback_summary
from sentinelai.pipeline import Pipeline
from sentinelai.rules import BruteForceDetector
from sentinelai.storage import Storage


class InsightTests(unittest.TestCase):
    def setUp(self):
        self.storage = Storage(":memory:")
        self.addCleanup(self.storage.conn.close)
        pipeline = Pipeline(self.storage, detectors=[BruteForceDetector(threshold=5, window_seconds=300)])
        for n in range(5):
            self.alerts = pipeline.ingest({"source": "t", "event_type": "auth_failure", "src_ip": "10.0.0.5",
                                           "timestamp": f"2026-12-10T10:00:0{n}+00:00"})

    def test_brute_force_cites_all_events(self):
        self.assertEqual(len(explain_alert(self.storage, self.alerts[-1].id)["events"]), 5)

    def test_feedback_latest_verdict_wins(self):
        iid = self.alerts[-1].id
        add_feedback(self.storage, iid, "true_positive", "asha")
        add_feedback(self.storage, iid, "false_positive", "asha")
        row = feedback_summary(self.storage)[0]
        self.assertEqual((row["true_positive"], row["false_positive"]), (0, 1))
        for bad in (("x", "asha"), ("true_positive", "system")):
            with self.assertRaises(Exception):
                add_feedback(self.storage, iid, *bad)

    def test_old_database_is_migrated_without_losing_alerts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "old.db")
            old = sqlite3.connect(path)
            old.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, rule_id TEXT, title TEXT, severity TEXT,"
                        " event_json TEXT, triage_json TEXT, created_at TEXT)")
            old.execute("INSERT INTO alerts VALUES (1,'R-AUTH-001','t','low','{}','{}','x')")
            old.commit()
            old.close()
            for _ in range(2):  # running twice must be safe
                storage = Storage(path)
                self.assertEqual(len(storage.list_alerts(10)), 1)
                storage.conn.close()
