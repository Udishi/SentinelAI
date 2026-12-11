import unittest
from pathlib import Path

import sentinelai
from sentinelai.pipeline import Pipeline
from sentinelai.storage import Storage
from sentinelai.threat_intel import Enricher, ThreatIntel

FEED = Path(sentinelai.__file__).with_name("threat_feed.json")


class FeatureTests(unittest.TestCase):
    def run_attack(self, ip, raw=None):
        storage = Storage(":memory:")
        self.addCleanup(storage.conn.close)
        pipeline = Pipeline(storage, enricher=Enricher(ThreatIntel.from_file(str(FEED))))
        event = {"source": "t", "event_type": "auth_failure", "src_ip": ip, "raw": raw or {}}
        return [pipeline.ingest(event) for _ in range(5)][-1][-1]

    def test_known_bad_ip_raises_risk_and_maps_to_attack(self):
        bad, clean = self.run_attack("203.0.113.9"), self.run_attack("10.0.0.5")
        self.assertGreater(bad.triage["risk_score"], clean.triage["risk_score"])
        self.assertEqual(bad.triage["mitre"]["id"], "T1110")

    def test_sender_cannot_forge_threat_intel(self):
        forged = {"threat_intel": [{"confidence": 100}]}
        alert = self.run_attack("10.0.0.5", forged)
        self.assertNotIn("threat_intel", alert.event["raw"])
        self.assertEqual(alert.triage["risk_score"], self.run_attack("10.0.0.5").triage["risk_score"])
