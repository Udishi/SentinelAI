import os, unittest
from unittest import mock

from sentinelai import investigate
from sentinelai.guardian import (GuardianError, create_org, list_assets, register_asset, scan_asset, scan_detail,
                                 scan_history, verify_asset)
from sentinelai.incidents import IncidentManager
from sentinelai.pipeline import Pipeline
from sentinelai.rules import BruteForceDetector
from sentinelai.soc import simulate
from sentinelai.storage import Storage

RESULT = {"host": "example.com", "score": 80, "grade": "B", "encryption": {},
          "findings": [{"level": "medium", "title": "No CSP", "why": "w", "fix": "f"}]}


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.s = Storage(":memory:")
        self.addCleanup(self.s.conn.close)
        self.a, self.b = create_org(self.s, "A", "olive"), create_org(self.s, "B", "bob")
        register_asset(self.s, self.a, "olive", "example.com")
        self.asset = list_assets(self.s, self.a, "olive")[0]

    def verify(self):
        verify_asset(self.s, self.a, "olive", self.asset["id"], fetch=lambda d, p: (200, self.asset["verification"]["content"]))

    def test_only_verified_assets_are_scanned(self):
        with self.assertRaises(GuardianError):
            scan_asset(self.s, self.a, "olive", self.asset["id"], scanner=lambda d: RESULT)

    def test_scan_history_failure_gap_and_isolation(self):
        self.verify()
        run = scan_asset(self.s, self.a, "olive", self.asset["id"], scanner=lambda d: RESULT)
        self.assertEqual((run["status"], run["score"], run["findings"]), ("completed", 80, 1))
        with self.assertRaises(GuardianError):  # second scan inside the minimum gap
            scan_asset(self.s, self.a, "olive", self.asset["id"], scanner=lambda d: RESULT)
        def broken(domain):
            raise ValueError("could not reach the site")
        failed = scan_asset(self.s, self.a, "olive", self.asset["id"], scanner=broken, min_gap=0)
        self.assertEqual((failed["status"], failed["score"]), ("failed", None))
        self.assertEqual([r["status"] for r in scan_history(self.s, self.a, "olive")], ["failed", "completed"])
        self.assertEqual(scan_detail(self.s, self.a, "olive", run["id"])["result"]["findings"][0]["title"], "No CSP")
        self.assertEqual(scan_history(self.s, self.b, "bob"), [])
        with self.assertRaises(GuardianError):
            scan_detail(self.s, self.b, "bob", run["id"])

    def test_one_scan_at_a_time(self):
        self.verify()
        with mock.patch("sentinelai.guardian._running", {self.asset["id"]}):
            with self.assertRaises(GuardianError):
                scan_asset(self.s, self.a, "olive", self.asset["id"], scanner=lambda d: RESULT, min_gap=0)


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.s = Storage(":memory:")
        self.addCleanup(self.s.conn.close)
        manager = IncidentManager(self.s)
        self.p = Pipeline(self.s, incidents=manager, detectors=[BruteForceDetector(threshold=5, window_seconds=300)])
        simulate(self.p)
        self.iid = manager.list()[0]["id"]

    def test_suggested_answers_cite_real_evidence(self):
        for question in investigate.QUESTIONS:
            reply = investigate.answer(self.p, self.iid, question, "asha")
            self.assertTrue(reply["claims"], question)
            for claim in reply["claims"]:
                self.assertIn(claim["kind"], investigate.KINDS)
                for ref in claim["evidence"]:
                    self.assertIn(ref, reply["evidence"])
        self.assertEqual(len(investigate.history(self.s, self.iid)), 5)

    def test_people_only_and_unknown_incident(self):
        with self.assertRaises(Exception):
            investigate.answer(self.p, self.iid, "What happened?", "system")
        with self.assertRaises(ValueError):
            investigate.answer(self.p, 999, "What happened?", "asha")

    def test_free_text_needs_a_provider_and_model_output_is_validated(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SENTINELAI_LLM_API_KEY", None)
            self.assertIn("AI provider", investigate.answer(self.p, self.iid, "Is it bad?", "asha")["note"])
        first = next(k for k in investigate._evidence(self.p, self.iid)[1] if k.startswith("A"))
        parsed = {"claims": [
            {"text": "Alert raised.", "kind": "observed", "evidence": [first]},
            {"text": "Cites nothing real.", "kind": "observed", "evidence": ["E99999"]},
            {"text": "The attacker is guilty.", "kind": "hypothesis", "evidence": []},
            {"text": "Traffic from 8.8.8.8 seen.", "kind": "hypothesis", "evidence": []}]}
        with mock.patch.dict(os.environ, {"SENTINELAI_LLM_API_KEY": "x"}), mock.patch.object(investigate, "_ask_model", return_value=parsed):
            reply = investigate.answer(self.p, self.iid, "Is it bad?", "asha")
        self.assertEqual([c["text"] for c in reply["claims"]], ["Alert raised."])
        with mock.patch.dict(os.environ, {"SENTINELAI_LLM_API_KEY": "x"}), mock.patch.object(investigate, "_ask_model", side_effect=RuntimeError("down")):
            self.assertEqual(investigate.answer(self.p, self.iid, "Is it bad?", "asha")["claims"], [])
        investigate.rate(self.s, reply["id"], "helpful", "asha")
        self.assertEqual(next(m for m in investigate.history(self.s, self.iid) if m["id"] == reply["id"])["rating"], "helpful")
