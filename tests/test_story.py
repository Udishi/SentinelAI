import unittest
from sentinelai.pipeline import Pipeline
from sentinelai.soc import simulate
from sentinelai.storage import Storage
from sentinelai.story import graph, review, storyline
from sentinelai import tuning


class StoryTests(unittest.TestCase):
    def test_inference_review_and_order(self):
        storage = Storage(":memory:")
        self.addCleanup(storage.conn.close)
        pipeline = Pipeline(storage)
        tuning.apply(pipeline)
        simulate(pipeline)
        edge = next(e for e in graph(storage)["edges"] if e["label"] == "possible compromise")
        self.assertEqual(edge["kind"], "inferred")
        review(storage, edge["key"], "rejected", "asha")
        self.assertIn("rejected", [e["review"] for e in graph(storage)["edges"]])
        story = storyline(storage, "ip:203.0.113.9")
        self.assertEqual([s["type"] for s in story["steps"]][:2], ["auth_failure", "auth_success"])
        self.assertTrue(story["progression"][0].startswith("T1110"))
        with self.assertRaises(ValueError):
            review(storage, "made|up|edge", "confirmed", "asha")
