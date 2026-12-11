import unittest
from sentinelai.purple import evaluate


class PurpleTests(unittest.TestCase):
    def test_reproducible_and_counts_add_up(self):
        first = evaluate(runs=4)
        self.assertEqual(first, evaluate(runs=4))
        self.assertEqual(sum(first["matrix"].values()), 40)

    def test_ml_adds_spray_detection(self):
        row = lambda r: next(s for s in r["scenarios"] if s["scenario"] == "Password spraying")
        self.assertEqual(row(evaluate(runs=4))["detected"], 0)
        self.assertEqual(row(evaluate(runs=4, use_ml=True))["detected"], 4)

    def test_bad_parameters_rejected(self):
        for bad in ({"runs": 1000}, {"threshold": 0}, {"window": "x"}):
            with self.assertRaises(ValueError):
                evaluate(**bad)
