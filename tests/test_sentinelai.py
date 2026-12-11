from sentinelai.rules import BruteForceDetector
import json
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from sentinelai.api import make_handler
from sentinelai.models import Event
from sentinelai.pipeline import Pipeline
from sentinelai.storage import Storage


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.pipeline = Pipeline(Storage(":memory:"))

    def test_failed_login_creates_low_alert(self):
        alerts = self.pipeline.ingest({"source": "auth", "event_type": "auth_failure"})
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "low")
        self.assertIn("score", alerts[0].triage)

    def test_benign_event_creates_no_alert(self):
        self.assertEqual(self.pipeline.ingest({"source": "app", "event_type": "login_ok"}), [])

    def test_suspicious_keyword_creates_high_alert(self):
        alerts = self.pipeline.ingest(
            {"source": "edr", "event_type": "process", "message": "Mimikatz run"}
        )
        self.assertEqual([a.rule_id for a in alerts], ["R-PROC-001"])
        self.assertEqual(alerts[0].severity, "high")

    def test_invalid_event_rejected(self):
        with self.assertRaises(ValueError):
            Event.from_dict({"event_type": "x"})
        with self.assertRaises(ValueError):
            Event.from_dict({"source": "s", "event_type": "x", "message": 5})

    def test_alerts_persisted(self):
        self.pipeline.ingest({"source": "auth", "event_type": "auth_failure"})
        self.assertEqual(len(self.pipeline.storage.list_alerts()), 1)


class ParserTests(unittest.TestCase):
    def test_syslog_failed_ssh_is_parsed(self):
        from sentinelai.parsers import parse_syslog_line

        line = "Jan  5 10:22:01 web1 sshd[1234]: Failed password for alice from 10.0.0.5 port 22 ssh2"
        data = parse_syslog_line(line)
        self.assertEqual(data["event_type"], "auth_failure")
        self.assertEqual(data["user"], "alice")
        self.assertEqual(data["src_ip"], "10.0.0.5")
        self.assertEqual(data["source"], "syslog:web1:sshd")

    def test_syslog_unrelated_line_stays_generic(self):
        from sentinelai.parsers import parse_syslog_line

        data = parse_syslog_line("Jan  5 10:22:01 web1 cron[99]: job started")
        self.assertEqual(data["event_type"], "syslog")

    def test_garbage_returns_none(self):
        from sentinelai.parsers import parse_json_line, parse_syslog_line

        self.assertIsNone(parse_json_line("{not json"))
        self.assertIsNone(parse_json_line("[1, 2]"))
        self.assertIsNone(parse_syslog_line("no structure here"))

    def test_unknown_format_rejected(self):
        from sentinelai.parsers import parse_line

        with self.assertRaises(ValueError):
            parse_line("x", "xml")


class FileIngestTests(unittest.TestCase):
    def test_ingest_file_counts_and_skips_bad_lines(self):
        import os
        import tempfile

        content = "\n".join(
            [
                '{"source": "auth", "event_type": "auth_failure"}',
                "{broken json",
                '{"source": "edr", "event_type": "process", "message": "mimikatz"}',
                "",
            ]
        )
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".log", encoding="utf-8") as fh:
            fh.write(content)
            path = fh.name
        try:
            pipeline = Pipeline(Storage(":memory:"))
            counts = pipeline.ingest_file(path, "json")
        finally:
            os.unlink(path)
        self.assertEqual(counts, {"lines": 3, "parsed": 2, "skipped": 1, "alerts": 2})


class NormalizeTests(unittest.TestCase):
    def test_event_type_aliases_mapped(self):
        from sentinelai.normalize import normalize_event_type

        self.assertEqual(normalize_event_type("Logon-Failed"), "auth_failure")
        self.assertEqual(normalize_event_type("process created"), "process")
        self.assertEqual(normalize_event_type("custom_thing"), "custom_thing")

    def test_timestamp_converted_to_utc(self):
        from sentinelai.normalize import normalize_timestamp

        self.assertEqual(
            normalize_timestamp("2024-01-05T12:00:00+02:00"), "2024-01-05T10:00:00+00:00"
        )
        self.assertEqual(normalize_timestamp("2024-01-05T10:00:00Z"), "2024-01-05T10:00:00+00:00")
        self.assertEqual(normalize_timestamp("2024-01-05T10:00:00"), "2024-01-05T10:00:00+00:00")

    def test_bad_timestamp_rejected(self):
        from sentinelai.normalize import normalize_timestamp

        with self.assertRaises(ValueError):
            normalize_timestamp("yesterday-ish")

    def test_invalid_ip_dropped_and_valid_canonicalized(self):
        from sentinelai.normalize import normalize_ip

        self.assertIsNone(normalize_ip("999.1.1.1"))
        self.assertIsNone(normalize_ip("not-an-ip"))
        self.assertEqual(normalize_ip(" 2001:DB8::1 "), "2001:db8::1")

    def test_pipeline_normalizes_before_detection(self):
        # "Logon-Failed" is an alias, so the auth rule must still fire.
        pipeline = Pipeline(Storage(":memory:"))
        alerts = pipeline.ingest(
            {"source": " AUTH ", "event_type": "Logon-Failed", "user": " Alice ", "src_ip": "10.0.0.5"}
        )
        self.assertEqual([a.rule_id for a in alerts], ["R-AUTH-001"])
        self.assertEqual(alerts[0].event["user"], "alice")
        self.assertEqual(alerts[0].event["source"], "auth")


class DetectionTests(unittest.TestCase):
    def _fail(self, pipeline, ip, ts):
        return pipeline.ingest(
            {"source": "auth", "event_type": "auth_failure", "src_ip": ip, "timestamp": ts}
        )

    def _ids(self, alerts):
        return [a.rule_id for a in alerts]

    def test_brute_force_fires_on_fifth_failure_only(self):
        p = Pipeline(Storage(":memory:"))
        results = [
            self._fail(p, "10.0.0.5", f"2024-01-05T10:00:{s:02d}+00:00") for s in (0, 10, 20, 30, 40)
        ]
        brute = [r for alerts in results for r in self._ids(alerts) if r == "R-AUTH-002"]
        self.assertEqual(brute, ["R-AUTH-002"])
        self.assertEqual(self._ids(results[3]), ["R-AUTH-001"])

    def test_brute_force_resets_after_alert(self):
        p = Pipeline(Storage(":memory:"))
        for s in range(0, 50, 10):  # 5 failures -> one alert, counter reset
            self._fail(p, "10.0.0.5", f"2024-01-05T10:00:{s:02d}+00:00")
        later = [self._fail(p, "10.0.0.5", f"2024-01-05T10:01:{s:02d}+00:00") for s in range(0, 40, 10)]
        self.assertFalse(any("R-AUTH-002" in self._ids(a) for a in later))

    def test_spread_out_failures_do_not_trigger(self):
        p = Pipeline(Storage(":memory:"), detectors=[BruteForceDetector(threshold=5, window_seconds=300)])
        results = [self._fail(p, "10.0.0.5", f"2024-01-05T{h:02d}:00:00+00:00") for h in range(6, 12)]
        self.assertFalse(any("R-AUTH-002" in self._ids(a) for a in results))

    def test_failures_from_different_ips_do_not_combine(self):
        p = Pipeline(Storage(":memory:"))
        results = [self._fail(p, f"10.0.0.{i}", "2024-01-05T10:00:00+00:00") for i in range(1, 10)]
        self.assertFalse(any("R-AUTH-002" in self._ids(a) for a in results))

    def test_detector_rejects_bad_config(self):
        with self.assertRaises(ValueError):
            BruteForceDetector(threshold=1)
        with self.assertRaises(ValueError):
            BruteForceDetector(window_seconds=0)

    def test_encoded_powershell_detected(self):
        p = Pipeline(Storage(":memory:"))
        alerts = p.ingest(
            {"source": "edr", "event_type": "process",
             "message": "powershell.exe -nop -w hidden -enc SQBFAFgA"}
        )
        self.assertEqual(self._ids(alerts), ["R-PROC-002"])

    def test_plain_powershell_not_flagged(self):
        p = Pipeline(Storage(":memory:"))
        self.assertEqual(p.ingest({"source": "edr", "event_type": "process",
                                   "message": "powershell.exe Get-Date"}), [])

    def test_shadow_file_access_detected(self):
        p = Pipeline(Storage(":memory:"))
        alerts = p.ingest({"source": "linux", "event_type": "file_access",
                           "message": "read /etc/shadow by www-data"})
        self.assertEqual(self._ids(alerts), ["R-FILE-001"])

    def test_privilege_change_detected(self):
        p = Pipeline(Storage(":memory:"))
        alerts = p.ingest({"source": "ad", "event_type": "privilege_change", "user": "bob"})
        self.assertEqual(self._ids(alerts), ["R-PRIV-001"])
        self.assertEqual(alerts[0].severity, "medium")

    def test_triage_keeps_detector_context(self):
        p = Pipeline(Storage(":memory:"))
        alerts = [self._fail(p, "10.0.0.5", f"2024-01-05T10:00:{s:02d}+00:00") for s in (0, 10, 20, 30, 40)][-1]
        brute = [a for a in alerts if a.rule_id == "R-AUTH-002"][0]
        self.assertEqual(brute.triage["failed_attempts"], 5)
        self.assertIn("score", brute.triage)


class AnomalyTests(unittest.TestCase):
    def _baseline_events(self):
        # 12 normal events at 09:00-ish UTC with similar message lengths.
        from sentinelai.normalize import normalize_event

        msgs = ["user login ok", "user login ok!", "user login ok!!", "user session open",
                "user session opened", "user session closed", "user logout ok",
                "user logout ok!", "user refresh", "user refresh ok", "user refresh done",
                "user activity"]
        return [
            normalize_event(Event(source="app", event_type="login_ok",
                                  timestamp=f"2024-01-05T09:{i:02d}:00+00:00", message=m))
            for i, m in enumerate(msgs)
        ]

    def test_unfitted_detector_never_alerts(self):
        from sentinelai.anomaly import AnomalyDetector

        det = AnomalyDetector()
        self.assertIsNone(det.observe(Event(source="a", event_type="x")))

    def test_fit_requires_enough_events(self):
        from sentinelai.anomaly import AnomalyDetector

        with self.assertRaises(ValueError):
            AnomalyDetector(min_baseline=10).fit(self._baseline_events()[:3])

    def test_normal_event_not_flagged(self):
        from sentinelai.anomaly import AnomalyDetector
        from sentinelai.normalize import normalize_event

        det = AnomalyDetector().fit(self._baseline_events())
        normal = normalize_event(Event(source="app", event_type="login_ok",
                                       timestamp="2024-01-05T09:05:00+00:00",
                                       message="user login ok"))
        self.assertIsNone(det.observe(normal))

    def test_off_hours_event_flagged_with_explanation(self):
        from sentinelai.anomaly import AnomalyDetector
        from sentinelai.normalize import normalize_event

        det = AnomalyDetector().fit(self._baseline_events())
        odd = normalize_event(Event(source="app", event_type="login_ok",
                                    timestamp="2024-01-05T03:00:00+00:00",
                                    message="user login ok"))
        alert = det.observe(odd)
        self.assertIsNotNone(alert)
        self.assertEqual(alert.rule_id, "R-ML-001")
        self.assertGreaterEqual(alert.triage["anomaly_score"], 3.5)
        self.assertIn("hour_of_day", alert.triage["feature_scores"])

    def test_scores_are_deterministic(self):
        from sentinelai.anomaly import AnomalyDetector

        det = AnomalyDetector().fit(self._baseline_events())
        e = Event(source="a", event_type="x", timestamp="2024-01-05T03:00:00+00:00", message="hi")
        self.assertEqual(det.score(e), det.score(e))

    def test_constant_baseline_does_not_divide_by_zero(self):
        from sentinelai.anomaly import AnomalyDetector
        from sentinelai.normalize import normalize_event

        same = [normalize_event(Event(source="a", event_type="x",
                                      timestamp="2024-01-05T09:00:00+00:00", message="abcd"))
                for _ in range(12)]
        det = AnomalyDetector().fit(same)
        overall, _ = det.score(same[0])
        self.assertEqual(overall, 0.0)

    def test_detector_integrates_with_pipeline(self):
        from sentinelai.anomaly import AnomalyDetector

        det = AnomalyDetector().fit(self._baseline_events())
        p = Pipeline(Storage(":memory:"), detectors=[det])
        alerts = p.ingest({"source": "app", "event_type": "login_ok",
                           "timestamp": "2024-01-05T03:00:00+00:00", "message": "user login ok"})
        self.assertEqual([a.rule_id for a in alerts], ["R-ML-001"])

    def test_bad_config_rejected(self):
        from sentinelai.anomaly import AnomalyDetector

        with self.assertRaises(ValueError):
            AnomalyDetector(threshold=0)
        with self.assertRaises(ValueError):
            AnomalyDetector(min_baseline=1)


class ThreatIntelTests(unittest.TestCase):
    def _intel(self):
        from sentinelai.threat_intel import ThreatIntel

        return ThreatIntel.from_dict({
            "indicators": [
                {"type": "ip", "value": "203.0.113.9", "category": "scanner",
                 "confidence": 90, "source": "test-feed"},
                {"type": "user", "value": "Mallory", "category": "compromised_account",
                 "confidence": 40, "source": "test-feed"},
            ]
        })

    def test_feed_validation_rejects_bad_entries(self):
        from sentinelai.threat_intel import ThreatIntel

        bad_feeds = [
            {"indicators": [{"type": "domain", "value": "x", "confidence": 1}]},
            {"indicators": [{"type": "ip", "value": "999.1.1.1", "confidence": 50}]},
            {"indicators": [{"type": "ip", "value": "1.2.3.4", "confidence": 101}]},
            {"indicators": [{"type": "ip", "value": "1.2.3.4", "confidence": True}]},
            {"nope": []},
        ]
        for feed in bad_feeds:
            with self.subTest(feed=feed), self.assertRaises(ValueError):
                ThreatIntel.from_dict(feed)

    def test_lookup_normalizes_case_and_whitespace(self):
        intel = self._intel()
        self.assertIsNotNone(intel.lookup("user", "mallory"))
        self.assertIsNotNone(intel.lookup("ip", "203.0.113.9"))
        self.assertIsNone(intel.lookup("ip", "10.0.0.1"))

    def test_enricher_attaches_context_without_changing_fields(self):
        from sentinelai.threat_intel import Enricher
        from sentinelai.normalize import normalize_event

        event = normalize_event(Event(source="fw", event_type="traffic", src_ip="203.0.113.9"))
        enriched = Enricher(self._intel()).enrich(event)
        self.assertEqual(enriched.src_ip, event.src_ip)
        self.assertEqual(enriched.raw["threat_intel"][0]["category"], "scanner")
        self.assertEqual(event.raw, {})  # original event is not mutated

    def test_clean_event_passes_through_unchanged(self):
        from sentinelai.threat_intel import Enricher

        event = Event(source="fw", event_type="traffic", src_ip="10.0.0.1")
        self.assertIs(Enricher(self._intel()).enrich(event), event)

    def test_high_confidence_intel_raises_triage_score(self):
        from sentinelai.threat_intel import Enricher
        from sentinelai.triage import HeuristicTriager

        plain = Pipeline(Storage(":memory:"))
        enriched = Pipeline(Storage(":memory:"), enricher=Enricher(self._intel()))
        data = {"source": "fw", "event_type": "auth_failure", "src_ip": "203.0.113.9"}
        base = plain.ingest(dict(data))[0].triage["score"]
        boosted = enriched.ingest(dict(data))[0]
        self.assertEqual(boosted.triage["score"], base + HeuristicTriager.INTEL_BONUS)
        self.assertEqual(boosted.triage["intel_matches"], 1)

    def test_low_confidence_intel_does_not_boost(self):
        from sentinelai.threat_intel import Enricher

        p = Pipeline(Storage(":memory:"), enricher=Enricher(self._intel()))
        alert = p.ingest({"source": "app", "event_type": "auth_failure", "user": "Mallory"})[0]
        self.assertEqual(alert.triage["intel_matches"], 1)
        # Low severity (25), no src_ip, and confidence 40 is below the bonus threshold.
        self.assertEqual(alert.triage["score"], 25)

    def test_feed_loads_from_file(self):
        import json
        import os
        import tempfile

        from sentinelai.threat_intel import ThreatIntel

        feed = {"indicators": [{"type": "ip", "value": "198.51.100.7", "confidence": 80}]}
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json", encoding="utf-8") as fh:
            json.dump(feed, fh)
            path = fh.name
        try:
            self.assertEqual(len(ThreatIntel.from_file(path)), 1)
        finally:
            os.unlink(path)


class ExplainTests(unittest.TestCase):
    def _alert(self, **overrides):
        from sentinelai.models import Alert

        event = {"source": "auth", "event_type": "auth_failure", "user": "alice",
                 "src_ip": "10.0.0.5", "timestamp": "2024-01-05T10:00:00+00:00",
                 "message": "Failed password"}
        event.update(overrides.pop("event", {}))
        return Alert(rule_id="R-AUTH-002", title="Possible brute-force login attempts",
                     severity="high", event=event,
                     triage={"score": 80, "priority": "p1", "failed_attempts": 5,
                             "window_seconds": 300}, **overrides)

    class FakeLLM:
        name = "fake"

        def __init__(self, reply):
            self.reply = reply
            self.prompts = []

        def complete(self, prompt):
            self.prompts.append(prompt)
            if isinstance(self.reply, Exception):
                raise self.reply
            return self.reply

    def test_evidence_is_numbered_and_message_truncated(self):
        from sentinelai.explain import build_evidence

        alert = self._alert(event={"message": "x" * 1000})
        evidence = build_evidence(alert)
        self.assertEqual(evidence[0], {"id": "E1", "field": "alert.rule_id", "value": "R-AUTH-002"})
        message = [e for e in evidence if e["field"] == "event.message"][0]
        self.assertEqual(len(message["value"]), 300)
        self.assertEqual([e["id"] for e in evidence], [f"E{i}" for i in range(1, len(evidence) + 1)])

    def test_prompt_quotes_values_and_lists_ids(self):
        from sentinelai.explain import build_evidence, build_prompt

        prompt = build_prompt(build_evidence(self._alert()))
        self.assertIn('E1 | alert.rule_id | "R-AUTH-002"', prompt)
        self.assertIn("Use ONLY the evidence", prompt)

    def test_valid_grounded_claims_are_kept(self):
        from sentinelai.explain import IncidentExplainer

        from sentinelai.explain import build_evidence

        ids = {e["field"]: e["id"] for e in build_evidence(self._alert())}
        reply = json.dumps({"summary": "Brute force from 10.0.0.5.",
                            "claims": [{"text": "Failures came from 10.0.0.5.",
                                        "evidence_ids": [ids["event.src_ip"]]}]})
        result = IncidentExplainer(self.FakeLLM(reply)).explain(self._alert())
        self.assertTrue(result.grounded)
        self.assertEqual(len(result.claims), 1)
        self.assertEqual(result.dropped_claims, 0)
        self.assertEqual(result.mode, "fake")

    def test_claim_citing_unknown_id_is_dropped(self):
        from sentinelai.explain import IncidentExplainer

        reply = json.dumps({"summary": "x", "claims": [
            {"text": "Something happened.", "evidence_ids": ["E999"]}]})
        result = IncidentExplainer(self.FakeLLM(reply)).explain(self._alert())
        self.assertFalse(result.grounded)
        self.assertEqual(result.dropped_claims, 1)

    def test_claim_with_no_citation_is_dropped(self):
        from sentinelai.explain import IncidentExplainer

        reply = json.dumps({"summary": "x", "claims": [{"text": "Unsupported.", "evidence_ids": []}]})
        self.assertFalse(IncidentExplainer(self.FakeLLM(reply)).explain(self._alert()).grounded)

    def test_hallucinated_ip_is_dropped(self):
        from sentinelai.explain import IncidentExplainer, build_evidence

        ids = {e["field"]: e["id"] for e in build_evidence(self._alert())}
        reply = json.dumps({"summary": "Attack from 198.51.100.99.", "claims": [
            {"text": "Attacker IP was 198.51.100.99.", "evidence_ids": [ids["event.src_ip"]]},
            {"text": "Failures came from 10.0.0.5.", "evidence_ids": [ids["event.src_ip"]]},
        ]})
        result = IncidentExplainer(self.FakeLLM(reply)).explain(self._alert())
        self.assertEqual(result.dropped_claims, 1)
        self.assertEqual([c["text"] for c in result.claims], ["Failures came from 10.0.0.5."])
        # The summary contained an unverified IP, so it must be rebuilt from verified claims.
        self.assertNotIn("198.51.100.99", result.summary)

    def test_non_json_output_gives_fallback(self):
        from sentinelai.explain import FALLBACK_SUMMARY, IncidentExplainer

        result = IncidentExplainer(self.FakeLLM("Sure! Here is my analysis...")).explain(self._alert())
        self.assertFalse(result.grounded)
        self.assertEqual(result.summary, FALLBACK_SUMMARY)

    def test_json_wrapped_in_prose_is_accepted(self):
        from sentinelai.explain import IncidentExplainer, build_evidence

        ids = {e["field"]: e["id"] for e in build_evidence(self._alert())}
        reply = 'Here you go: {"summary": "ok", "claims": [{"text": "Rule fired.", "evidence_ids": ["%s"]}]} Thanks' % ids["alert.rule_id"]
        self.assertTrue(IncidentExplainer(self.FakeLLM(reply)).explain(self._alert()).grounded)

    def test_backend_error_never_leaks_details(self):
        from sentinelai.explain import FALLBACK_SUMMARY, IncidentExplainer

        result = IncidentExplainer(self.FakeLLM(RuntimeError("key sk-secret rejected"))).explain(self._alert())
        self.assertEqual(result.summary, FALLBACK_SUMMARY)
        self.assertNotIn("sk-secret", result.summary)

    def test_template_backend_end_to_end_from_pipeline(self):
        from sentinelai.explain import IncidentExplainer, TemplateLLM

        p = Pipeline(Storage(":memory:"))
        alerts = p.ingest({"source": "auth", "event_type": "auth_failure", "user": "alice",
                           "src_ip": "10.0.0.5"})
        result = IncidentExplainer(TemplateLLM()).explain(alerts[0])
        self.assertTrue(result.grounded)
        self.assertEqual(result.mode, "template")
        self.assertIn("Authentication failure", result.claims[0]["text"])

    def test_openai_client_rejects_plain_http_remote_host(self):
        from sentinelai.explain import OpenAICompatibleClient

        with self.assertRaises(ValueError):
            OpenAICompatibleClient("http://example.com/v1", "m", "key")
        OpenAICompatibleClient("http://localhost:8080/v1", "m", "key")  # allowed

    def test_openai_client_needs_key_and_hides_it_in_repr(self):
        import os
        from unittest import mock

        from sentinelai.explain import OpenAICompatibleClient

        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                OpenAICompatibleClient.from_env()
        client = OpenAICompatibleClient("https://api.example.com/v1", "m", "sk-secret")
        self.assertNotIn("sk-secret", repr(client))


class RiskTests(unittest.TestCase):
    def _alert(self, severity, intel=None, triage=None):
        from sentinelai.models import Alert

        raw = {"threat_intel": intel} if intel else {}
        return Alert(rule_id="R-X", title="t", severity=severity,
                     event={"source": "s", "event_type": "e", "raw": raw},
                     triage=triage or {})

    def test_low_severity_no_context_is_low_risk(self):
        from sentinelai.risk import RiskScorer

        result = RiskScorer().score(self._alert("low"))
        self.assertEqual(result["risk_score"], 10)
        self.assertEqual(result["risk_level"], "low")
        self.assertEqual(result["risk_breakdown"], {"severity": 10})

    def test_intel_adds_scaled_points(self):
        from sentinelai.risk import RiskScorer

        intel = [{"confidence": 90}]
        result = RiskScorer().score(self._alert("high", intel=intel))
        # 70 base + round(20 * 0.9) = 18 -> 88
        self.assertEqual(result["risk_score"], 88)
        self.assertEqual(result["risk_level"], "critical")
        self.assertEqual(result["risk_breakdown"]["intel"], 18)

    def test_anomaly_points_are_capped(self):
        from sentinelai.risk import RiskScorer

        result = RiskScorer().score(self._alert("medium", triage={"anomaly_score": 50}))
        self.assertEqual(result["risk_breakdown"]["anomaly"], 10)
        self.assertEqual(result["risk_score"], 50)

    def test_repetition_bonus_needs_ten_failures(self):
        from sentinelai.risk import RiskScorer

        below = RiskScorer().score(self._alert("high", triage={"failed_attempts": 9}))
        at = RiskScorer().score(self._alert("high", triage={"failed_attempts": 10}))
        self.assertNotIn("repetition", below["risk_breakdown"])
        self.assertEqual(at["risk_breakdown"]["repetition"], 5)

    def test_score_never_exceeds_100(self):
        from sentinelai.risk import RiskScorer

        result = RiskScorer().score(self._alert("critical", intel=[{"confidence": 100}],
                                                triage={"anomaly_score": 9, "failed_attempts": 20}))
        self.assertEqual(result["risk_score"], 100)

    def test_pipeline_attaches_risk_to_alerts(self):
        p = Pipeline(Storage(":memory:"))
        alert = p.ingest({"source": "edr", "event_type": "process",
                          "message": "mimikatz sekurlsa"})[0]
        self.assertEqual(alert.triage["risk_score"], 70)
        self.assertEqual(alert.triage["risk_level"], "high")
        self.assertIn("severity", alert.triage["risk_breakdown"])


class IncidentTests(unittest.TestCase):
    def _setup(self):
        from sentinelai.incidents import IncidentManager

        storage = Storage(":memory:")
        manager = IncidentManager(storage)
        return Pipeline(storage, incidents=manager), manager

    def _fail(self, p, ip, user=None, ts="2024-01-05T10:00:00+00:00"):
        data = {"source": "auth", "event_type": "auth_failure", "src_ip": ip, "timestamp": ts}
        if user:
            data["user"] = user
        return p.ingest(data)

    def test_alerts_for_same_ip_join_one_incident(self):
        p, m = self._setup()
        self._fail(p, "10.0.0.5")
        self._fail(p, "10.0.0.5")
        incidents = m.list()
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["alert_count"], 2)

    def test_different_entities_make_separate_incidents(self):
        p, m = self._setup()
        self._fail(p, "10.0.0.5")
        self._fail(p, "10.0.0.6")
        self.assertEqual(len(m.list()), 2)

    def test_entity_falls_back_to_username(self):
        p, m = self._setup()
        p.ingest({"source": "app", "event_type": "auth_failure", "user": "Carol"})
        p.ingest({"source": "app", "event_type": "auth_failure", "user": "carol"})
        self.assertEqual(len(m.list()), 1)

    def test_severity_only_goes_up(self):
        p, m = self._setup()
        # A low-severity failure opens the incident for this IP.
        self._fail(p, "10.0.0.5")
        # A high-severity tool alert for the same IP raises the incident's severity.
        p.ingest({"source": "edr", "event_type": "process", "message": "mimikatz",
                  "src_ip": "10.0.0.5"})
        # A later low-severity alert must not lower it again.
        self._fail(p, "10.0.0.5")
        incidents = [i for i in m.list() if i["entity_key"] == "ip:10.0.0.5"]
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["severity"], "high")
        self.assertEqual(incidents[0]["alert_count"], 3)

    def test_status_workflow_enforced(self):
        from sentinelai.incidents import IncidentError

        p, m = self._setup()
        self._fail(p, "10.0.0.5")
        iid = m.list()[0]["id"]
        with self.assertRaises(IncidentError):
            m.set_status(iid, "resolved", "analyst")  # open -> resolved is not allowed
        m.set_status(iid, "investigating", "analyst")
        m.set_status(iid, "resolved", "analyst")
        m.set_status(iid, "closed", "analyst")
        with self.assertRaises(IncidentError):
            m.set_status(iid, "open", "analyst")  # closed is terminal

    def test_resolved_incident_is_not_reused_for_new_alerts(self):
        p, m = self._setup()
        self._fail(p, "10.0.0.5")
        iid = m.list()[0]["id"]
        m.set_status(iid, "investigating", "a")
        m.set_status(iid, "resolved", "a")
        self._fail(p, "10.0.0.5")
        self.assertEqual(len(m.list()), 2)

    def test_timeline_records_actions_and_actors(self):
        p, m = self._setup()
        self._fail(p, "10.0.0.5")
        iid = m.list()[0]["id"]
        m.assign(iid, "dana", "lead")
        m.add_note(iid, "checking VPN logs", "dana")
        timeline = m.get(iid)["timeline"]
        actions = [t["action"] for t in timeline]
        self.assertEqual(actions[0], "created")
        self.assertIn("assigned", actions)
        self.assertEqual(timeline[-1]["actor"], "dana")
        self.assertEqual(timeline[-1]["detail"], "checking VPN logs")

    def test_unknown_incident_and_bad_input_rejected(self):
        from sentinelai.incidents import IncidentError

        p, m = self._setup()
        with self.assertRaises(IncidentError):
            m.get(999)
        self._fail(p, "10.0.0.5")
        iid = m.list()[0]["id"]
        with self.assertRaises(IncidentError):
            m.assign(iid, "   ", "lead")
        with self.assertRaises(IncidentError):
            m.set_status(iid, "exploded", "lead")
        with self.assertRaises(IncidentError):
            m.list(status="bogus")

    def test_alert_cannot_be_attached_twice(self):
        from sentinelai.incidents import IncidentError

        p, m = self._setup()
        alert = self._fail(p, "10.0.0.5")[0]
        with self.assertRaises(IncidentError):
            m.attach(alert)

    def test_incident_api_is_read_only_and_returns_data(self):
        import json
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer

        p, m = self._setup()
        self._fail(p, "10.0.0.5")
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(p))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            with urllib.request.urlopen(base + "/api/incidents") as r:
                listing = json.load(r)["incidents"]
            self.assertEqual(len(listing), 1)
            with urllib.request.urlopen(f"{base}/api/incidents/{listing[0]['id']}") as r:
                self.assertIn("timeline", json.load(r))
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base}/api/incidents/9999")
            self.assertEqual(ctx.exception.code, 404)
            req = urllib.request.Request(f"{base}/api/incidents", data=b"{}", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 404)
        finally:
            server.shutdown()
            server.server_close()


class DashboardTests(unittest.TestCase):
    def _base(self):
        import threading
        from http.server import ThreadingHTTPServer

        from sentinelai.incidents import IncidentManager

        storage = Storage(":memory:")
        pipeline = Pipeline(storage, incidents=IncidentManager(storage))
        pipeline.ingest({"source": "auth", "event_type": "auth_failure", "src_ip": "10.0.0.5"})
        pipeline.ingest({"source": "edr", "event_type": "process",
                         "message": "mimikatz", "user": "bob"})
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(pipeline))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}"

    def test_index_served_with_security_headers(self):
        import urllib.request

        with urllib.request.urlopen(self._base() + "/") as r:
            self.assertEqual(r.status, 200)
            self.assertIn("text/html", r.headers["Content-Type"])
            self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
            self.assertEqual(r.headers["X-Frame-Options"], "DENY")
            body = r.read().decode("utf-8")
        self.assertIn("SentinelAI", body)
        # Strict CSP forbids inline script, so the page must not contain any.
        self.assertNotIn("<script>", body)
        self.assertNotIn(" onclick=", body)

    def test_static_assets_served_with_correct_types(self):
        import urllib.request

        base = self._base()
        with urllib.request.urlopen(base + "/dashboard/app.js") as r:
            self.assertIn("javascript", r.headers["Content-Type"])
        with urllib.request.urlopen(base + "/dashboard/style.css") as r:
            self.assertIn("text/css", r.headers["Content-Type"])

    def test_path_traversal_and_unknown_files_rejected(self):
        import urllib.error
        import urllib.request

        base = self._base()
        for path in ("/dashboard/../api.py", "/../sentinelai/api.py", "/static/app.js"):
            with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(base + path)
            self.assertEqual(ctx.exception.code, 404)

    def test_summary_counts_are_correct(self):
        import json
        import urllib.request

        with urllib.request.urlopen(self._base() + "/api/summary") as r:
            summary = json.load(r)
        self.assertEqual(summary["alert_total"], 2)
        self.assertEqual(summary["by_severity"]["low"], 1)
        self.assertEqual(summary["by_severity"]["high"], 1)
        self.assertEqual(summary["by_risk_level"]["low"], 1)
        self.assertEqual(summary["by_risk_level"]["high"], 1)
        self.assertEqual(summary["open_incidents"], 2)  # two separate entities
        self.assertEqual(summary["top_risks"][0]["risk_level"], "high")
        self.assertEqual(summary["top_risks"][0]["entity"], "bob")


class ReportTests(unittest.TestCase):
    def _setup(self):
        from sentinelai.incidents import IncidentManager

        storage = Storage(":memory:")
        manager = IncidentManager(storage)
        pipeline = Pipeline(storage, incidents=manager)
        pipeline.ingest({"source": "auth", "event_type": "auth_failure", "src_ip": "10.0.0.5",
                         "user": "alice", "message": "Failed password | <b>x</b> `y`"})
        pipeline.ingest({"source": "fw", "event_type": "traffic", "src_ip": "203.0.113.9"})
        pipeline.ingest({"source": "edr", "event_type": "process", "src_ip": "10.0.0.5",
                         "message": "mimikatz"})
        return pipeline, manager

    def test_report_lists_alerts_timeline_and_recommendations(self):
        from sentinelai.reports import build_incident_report

        pipeline, manager = self._setup()
        iid = [i for i in manager.list() if i["entity_key"] == "ip:10.0.0.5"][0]["id"]
        manager.assign(iid, "dana", "lead")
        report = build_incident_report(pipeline, iid)
        self.assertEqual(report["incident"]["assignee"], "dana")
        self.assertEqual(report["summary"]["alert_count"], 2)  # 203.0.113.9 is a separate incident
        rules = {r["reason"] for r in report["recommendations"]}
        self.assertIn("R-PROC-001", rules)
        self.assertIn("R-AUTH-001", rules)
        self.assertEqual(report["recommendations"][0]["urgency"], "critical")
        self.assertIn("assigned", [t["action"] for t in report["timeline"]])

    def test_recommendations_cite_evidence_alert_ids(self):
        from sentinelai.reports import build_incident_report

        pipeline, manager = self._setup()
        iid = [i for i in manager.list() if i["entity_key"] == "ip:10.0.0.5"][0]["id"]
        report = build_incident_report(pipeline, iid)
        alert_ids = {a["id"] for a in report["alerts"]}
        for rec in report["recommendations"]:
            self.assertTrue(set(rec["evidence_alert_ids"]) <= alert_ids)

    def test_report_is_read_only(self):
        from sentinelai.reports import build_incident_report

        pipeline, manager = self._setup()
        iid = manager.list()[0]["id"]
        before = manager.get(iid)
        build_incident_report(pipeline, iid)
        self.assertEqual(manager.get(iid), before)

    def test_unknown_incident_rejected(self):
        from sentinelai.incidents import IncidentError
        from sentinelai.reports import build_incident_report

        pipeline, _ = self._setup()
        with self.assertRaises(IncidentError):
            build_incident_report(pipeline, 9999)

    def test_markdown_escapes_untrusted_log_text(self):
        from sentinelai.reports import build_incident_report, render_markdown

        pipeline, manager = self._setup()
        iid = [i for i in manager.list() if i["entity_key"] == "ip:10.0.0.5"][0]["id"]
        md = render_markdown(build_incident_report(pipeline, iid))
        self.assertNotIn("<b>x</b>", md)           # raw HTML tags must not survive
        self.assertIn("\\<b\\>x\\</b\\>", md)     # but they are escaped, not dropped
        self.assertIn("\\`y\\`", md)
        self.assertIn("# Investigation report: incident", md)

    def test_recommendation_with_unknown_rule_is_skipped(self):
        from sentinelai.recommendations import recommend

        recs = recommend([{"id": 1, "rule_id": "R-UNKNOWN", "risk_level": "low", "threat_intel": []}], "low")
        self.assertEqual(recs, [])

    def test_threat_intel_adds_recommendation(self):
        from sentinelai.recommendations import recommend

        recs = recommend([{"id": 7, "rule_id": "R-AUTH-001", "risk_level": "low",
                           "threat_intel": [{"confidence": 90}]}], "low")
        self.assertTrue(any(r["reason"] == "threat intelligence match" for r in recs))

    def test_report_endpoint_json_and_markdown(self):
        import json
        import threading
        import urllib.request
        from http.server import ThreadingHTTPServer

        pipeline, manager = self._setup()
        iid = manager.list()[0]["id"]
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(pipeline))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}/api/incidents/{iid}/report"
        with urllib.request.urlopen(base) as r:
            self.assertIn("recommendations", json.load(r))
        with urllib.request.urlopen(base + "?format=markdown") as r:
            self.assertIn("text/markdown", r.headers["Content-Type"])
            self.assertIn("Recommendations", r.read().decode("utf-8"))


class GovernanceTests(unittest.TestCase):
    def _setup(self):
        from sentinelai.incidents import IncidentManager

        storage = Storage(":memory:")
        manager = IncidentManager(storage)
        pipeline = Pipeline(storage, incidents=manager)
        pipeline.ingest({"source": "edr", "event_type": "process",
                         "message": "mimikatz", "src_ip": "10.0.0.5"})
        return pipeline, manager, manager.list()[0]["id"]

    def test_software_actors_cannot_change_incidents(self):
        from sentinelai.governance import GovernanceError

        _, m, iid = self._setup()
        for actor in ("system", "AI", "llm", "template", "", "   ", None):
            with self.subTest(actor=actor):
                with self.assertRaises(GovernanceError):
                    m.set_status(iid, "investigating", actor)
                with self.assertRaises(GovernanceError):
                    m.assign(iid, "dana", actor)
                with self.assertRaises(GovernanceError):
                    m.add_note(iid, "x", actor)
                with self.assertRaises(GovernanceError):
                    m.set_disposition(iid, "confirmed_malicious", actor)
        self.assertEqual(m.get(iid)["incident"]["status"], "open")

    def test_pipeline_never_changes_status_or_disposition(self):
        p, m, iid = self._setup()
        for _ in range(10):
            p.ingest({"source": "auth", "event_type": "auth_failure", "src_ip": "10.0.0.5"})
        inc = m.get(iid)["incident"]
        self.assertEqual(inc["status"], "open")
        self.assertEqual(inc["disposition"], "undetermined")

    def test_human_sets_disposition_and_it_is_audited(self):
        _, m, iid = self._setup()
        m.set_disposition(iid, "suspicious", "dana")
        detail = m.get(iid)
        self.assertEqual(detail["incident"]["disposition"], "suspicious")
        self.assertEqual(detail["timeline"][-1]["action"], "disposition_set")
        self.assertEqual(detail["timeline"][-1]["actor"], "dana")

    def test_unknown_disposition_rejected(self):
        from sentinelai.incidents import IncidentError

        _, m, iid = self._setup()
        with self.assertRaises(IncidentError):
            m.set_disposition(iid, "guilty", "dana")

    def test_conclusion_language_detected(self):
        from sentinelai.governance import contains_conclusion

        for text in ("The user is guilty.", "This host is the attacker.",
                     "Confirmed intrusion.", "Mallory is responsible for this."):
            self.assertTrue(contains_conclusion(text), text)
        for text in ("Failures came from 10.0.0.5.", "Indicator matches a known scanner list."):
            self.assertFalse(contains_conclusion(text), text)

    def test_explanation_stating_guilt_is_dropped(self):
        from sentinelai.explain import IncidentExplainer
        from sentinelai.models import Alert

        class GuiltyLLM:
            name = "guilty-fake"

            def complete(self, prompt):
                return json.dumps({"summary": "alice is guilty.", "claims": [
                    {"text": "alice is guilty of the attack.", "evidence_ids": ["E1"]}]})

        alert = Alert(rule_id="R-PROC-001", title="t", severity="high",
                      event={"source": "edr", "event_type": "process"})
        result = IncidentExplainer(GuiltyLLM()).explain(alert)
        self.assertFalse(result.grounded)
        self.assertEqual(result.dropped_claims, 1)
        self.assertTrue(result.requires_human_review)

    def test_every_recommendation_requires_human_approval(self):
        from sentinelai.reports import build_incident_report

        p, _, iid = self._setup()
        report = build_incident_report(p, iid)
        self.assertTrue(report["recommendations"])
        self.assertTrue(all(r["requires_human_approval"] for r in report["recommendations"]))
        self.assertTrue(report["human_review_required"])
        self.assertEqual(report["disposition"], "undetermined")


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = Pipeline(Storage(":memory:"))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.pipeline))
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def test_health(self):
        with urllib.request.urlopen(self._url("/health")) as r:
            self.assertEqual(json.load(r), {"status": "ok"})

    def test_post_event_then_list(self):
        body = json.dumps({"source": "auth", "event_type": "auth_failure"}).encode()
        req = urllib.request.Request(self._url("/api/events"), data=body, method="POST")
        with urllib.request.urlopen(req) as r:
            self.assertEqual(r.status, 201)
            self.assertEqual(json.load(r)["alerts_created"], 1)
        with urllib.request.urlopen(self._url("/api/alerts?limit=5")) as r:
            self.assertGreaterEqual(len(json.load(r)["alerts"]), 1)

    def test_bad_json_returns_400(self):
        req = urllib.request.Request(self._url("/api/events"), data=b"{not json", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
