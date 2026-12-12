import tempfile, unittest
from pathlib import Path

from sentinelai.guardian import (GuardianError, create_org, list_assets, normalize_domain, org_for,
                                 register_asset, set_monitoring, verify_asset)
from sentinelai.migrations import migrate
from sentinelai.storage import Storage


class GuardianTests(unittest.TestCase):
    def setUp(self):
        self.s = Storage(":memory:")
        self.addCleanup(self.s.conn.close)
        self.a = create_org(self.s, "Acme", "olive")
        self.b = create_org(self.s, "Beta", "bob")

    def token(self, org, user):
        return list_assets(self.s, org, user)[0]["verification"]["content"]

    def test_domain_validation(self):
        self.assertEqual(normalize_domain(" Example.COM. "), "example.com")
        self.assertEqual(normalize_domain("bücher.de"), "xn--bcher-kva.de")
        for bad in ("", "http://example.com", "example.com/x", "example.com:8080", "u@example.com", "localhost",
                    "127.0.0.1", "127.1", "10.0.0.1", "[::1]", "example", "a b.com", "-bad.com", "exa_mple.com",
                    "metadata.google.internal", "x.internal", "a" * 300 + ".com", None, 5):
            with self.assertRaises(GuardianError, msg=str(bad)):
                normalize_domain(bad)

    def test_duplicates_only_within_an_organisation(self):
        register_asset(self.s, self.a, "olive", "example.com")
        with self.assertRaises(GuardianError):
            register_asset(self.s, self.a, "olive", "EXAMPLE.com")
        register_asset(self.s, self.b, "bob", "example.com")

    def test_tenant_isolation(self):
        asset = register_asset(self.s, self.a, "olive", "example.com")
        self.assertEqual(list_assets(self.s, self.b, "bob"), [])
        for call in (lambda: verify_asset(self.s, self.b, "bob", asset["id"], fetch=lambda d, p: (200, "")),
                     lambda: set_monitoring(self.s, self.b, "bob", asset["id"], False)):
            with self.assertRaises(GuardianError):
                call()
        with self.assertRaises(GuardianError):
            list_assets(self.s, self.a, "bob")  # right organisation id, wrong person

    def test_viewer_cannot_register_and_strangers_get_no_organisation(self):
        with self.s.conn:
            self.s.conn.execute("INSERT INTO memberships VALUES (?, 'vic', 'viewer')", (self.a,))
        with self.assertRaises(GuardianError):
            register_asset(self.s, self.a, "vic", "example.org")
        with self.assertRaises(GuardianError):
            org_for(self.s, "mallory")

    def test_verification_and_monitoring_gate(self):
        register_asset(self.s, self.a, "olive", "example.com")
        with self.assertRaises(GuardianError):
            set_monitoring(self.s, self.a, "olive", 1, True)
        for bad in (lambda d, p: (404, ""), lambda d, p: (200, "sentinelai-verification=wrong"), lambda d, p: 1 / 0 if False else (_ for _ in ()).throw(OSError("down"))):
            with self.assertRaises(GuardianError):
                verify_asset(self.s, self.a, "olive", 1, fetch=bad)
        good = lambda d, p: (200, "x\n" + self.token(self.a, "olive") + "\n")
        self.assertEqual(verify_asset(self.s, self.a, "olive", 1, fetch=good)["verification_status"], "verified")
        self.assertTrue(set_monitoring(self.s, self.a, "olive", 1, True, 60)["monitoring_enabled"])

    def test_expiry_turns_monitoring_off(self):
        register_asset(self.s, self.a, "olive", "example.com")
        verify_asset(self.s, self.a, "olive", 1, fetch=lambda d, p: (200, self.token(self.a, "olive")))
        set_monitoring(self.s, self.a, "olive", 1, True)
        with self.s.conn:
            self.s.conn.execute("UPDATE assets SET verified_until = '2000-01-01T00:00:00+00:00'")
        asset = list_assets(self.s, self.a, "olive")[0]
        self.assertEqual((asset["verification_status"], asset["monitoring_enabled"]), ("expired", False))

    def test_verification_attempts_are_limited(self):
        register_asset(self.s, self.a, "olive", "example.com")
        for _ in range(10):
            with self.assertRaises(GuardianError):
                verify_asset(self.s, self.a, "olive", 1, fetch=lambda d, p: (404, ""))
        with self.assertRaises(GuardianError) as caught:
            verify_asset(self.s, self.a, "olive", 1, fetch=lambda d, p: (404, ""))
        self.assertIn("too many", str(caught.exception))

    def test_data_survives_restart_and_migrations_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "g.db")
            first = Storage(path)
            org = create_org(first, "Acme", "olive")
            register_asset(first, org, "olive", "example.com")
            first.conn.close()
            second = Storage(path)
            migrate(second.conn)
            self.assertEqual([a["domain"] for a in list_assets(second, org, "olive")], ["example.com"])
            second.conn.close()
