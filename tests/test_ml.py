import unittest
from sentinelai.ml import analyse
from sentinelai.pipeline import Pipeline
from sentinelai.storage import Storage


class MLTests(unittest.TestCase):
    def test_flags_slow_spray_but_not_a_typo(self):
        storage = Storage(":memory:")
        self.addCleanup(storage.conn.close)
        pipeline = Pipeline(storage)
        for n in range(12):
            pipeline.ingest({"source": "t", "event_type": "auth_failure", "src_ip": "192.0.2.50",
                             "user": f"u{n}", "timestamp": f"2026-12-10T{n:02d}:00:00+00:00"})
        pipeline.ingest({"source": "t", "event_type": "auth_failure", "src_ip": "192.0.2.7", "user": "a"})
        result = {r["ip"]: r["unusual"] for r in analyse(storage.list_alerts(100))}
        self.assertEqual(result, {"192.0.2.50": True, "192.0.2.7": False})
