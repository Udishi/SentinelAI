import unittest
from sentinelai import tuning
from sentinelai.insights import add_feedback
from sentinelai.pipeline import Pipeline
from sentinelai.storage import Storage


class TuningTests(unittest.TestCase):
    def setUp(self):
        self.storage = Storage(":memory:")
        self.addCleanup(self.storage.conn.close)
        self.pipeline = Pipeline(self.storage)
        tuning.apply(self.pipeline)
        for n in range(5):
            alerts = self.send(n)
        add_feedback(self.storage, alerts[-1].id, "false_positive", "asha")

    def send(self, n):
        return self.pipeline.ingest({"source": "t", "event_type": "auth_failure", "src_ip": "10.0.0.5",
                                     "timestamp": f"2026-12-10T10:00:{n:02d}+00:00"})

    def test_testing_changes_nothing(self):
        report = tuning.test_change(self.storage, 8, 300)
        self.assertEqual(report["history"]["candidate"]["false_removed"], 1)
        self.assertEqual(report["history"]["current"]["false_kept"], 1)
        self.assertEqual(tuning.current_rule(self.storage), (5, 300))

    def test_only_a_human_can_approve_and_it_takes_effect(self):
        with self.assertRaises(Exception):
            tuning.approve(self.pipeline, 8, 300, "system")
        tuning.approve(self.pipeline, 8, 300, "asha")
        self.assertEqual(self.pipeline.detectors[-1].threshold, 8)
        self.assertEqual(tuning.overview(self.storage)["versions"][0]["approved_by"], "asha")
