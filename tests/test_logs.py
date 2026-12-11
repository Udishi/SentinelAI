import tempfile, unittest
from pathlib import Path

from ingest_log import import_log
from sentinelai.parsers import parse_syslog_line
from sentinelai.storage import Storage

LINE = "{} web01 sshd[1]: Failed password for {} from 10.0.0.5 port 22 ssh2"


class LogTests(unittest.TestCase):
    def test_both_timestamp_styles(self):
        iso = parse_syslog_line(LINE.format("2026-12-10T10:00:00+05:30", "a"))
        self.assertEqual(iso["timestamp"], "2026-12-10T10:00:00+05:30")
        self.assertIn("-01-05T", parse_syslog_line(LINE.format("Jan  5 10:22:01", "a"))["timestamp"])

    def test_username_cannot_forge_source_ip(self):
        event = parse_syslog_line(LINE.format("Jan  5 10:22:01", "invalid user x from 1.2.3.4 port 1"))
        self.assertEqual(event["src_ip"], "10.0.0.5")

    def test_spread_out_failures_and_reimport(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            log.write_text("".join(LINE.format(f"2026-12-0{d}T10:00:00+00:00", "a") + "\n" for d in range(1, 6)))
            storage = Storage(":memory:")
            self.assertEqual(import_log(log, storage)["alerts"], 5)  # no brute-force alert
            with self.assertRaises(ValueError):
                import_log(log, storage)
            storage.conn.close()
