import unittest
from sentinelai.scanner import check_headers, grade, parse_target, public_ip


class ScannerTests(unittest.TestCase):
    def test_internal_and_odd_targets_blocked(self):
        for url in ("http://127.0.0.1", "localhost", "169.254.169.254", "10.0.0.1", "[::1]",
                    "file:///etc/passwd", "example.com:22", "https://a@example.com"):
            with self.assertRaises(ValueError, msg=url):
                public_ip(parse_target(url)[0])

    def test_grading(self):
        names = ("Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
                 "Referrer-Policy", "X-Frame-Options")
        self.assertEqual(grade(check_headers([(n, "x") for n in names], []))[1], "A")
        self.assertEqual(grade(check_headers([], ["id=1"]))[1], "F")
