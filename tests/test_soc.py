import unittest
from sentinelai.incidents import IncidentError, IncidentManager
from sentinelai.pipeline import Pipeline
from sentinelai.rules import BruteForceDetector
from sentinelai.soc import respond, simulate
from sentinelai.storage import Storage


class SocTests(unittest.TestCase):
    def test_simulate_then_respond(self):
        storage = Storage(":memory:")
        self.addCleanup(storage.conn.close)
        manager = IncidentManager(storage)
        pipeline = Pipeline(storage, incidents=manager, detectors=[BruteForceDetector(threshold=5, window_seconds=300)])
        self.assertGreaterEqual(simulate(pipeline)["alerts"], 8)
        iid = manager.list()[0]["id"]
        respond(manager, iid, "status", "investigating", "asha")
        self.assertEqual(manager.get(iid)["incident"]["status"], "investigating")
        with self.assertRaises(IncidentError):
            respond(manager, iid, "delete", "", "asha")
