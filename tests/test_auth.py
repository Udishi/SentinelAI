import http.client, tempfile, threading, unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from sentinelai.auth import Auth, create_user, make_secure_handler
from sentinelai.pipeline import Pipeline
from sentinelai.storage import Storage


class AuthTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "users.json"
        create_user(path, "analyst", "correct-horse-battery")
        self.auth, storage = Auth(path), Storage(":memory:")
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_secure_handler(Pipeline(storage), self.auth))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(storage.conn.close)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_port

    def call(self, method, path, body=None, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        reply = conn.getresponse()
        reply.read()
        conn.close()
        return reply

    def login(self, password):
        return self.call("POST", "/login", f"username=analyst&password={password}")

    def test_access_control_and_sessions(self):
        self.assertEqual(self.call("GET", "/").status, 303)
        self.assertEqual(self.call("GET", "/api/alerts").status, 401)
        event = '{"source":"t","event_type":"auth_failure"}'
        self.assertEqual(self.call("POST", "/api/events", event).status, 401)
        self.assertEqual(self.call("POST", "/api/events", event, X_API_Key=self.auth.user["api_key"]).status, 201)
        reply = self.login("correct-horse-battery")
        cookie = reply.getheader("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        session = cookie.split(";")[0]
        self.assertEqual(self.call("GET", "/api/alerts", Cookie=session).status, 200)
        self.call("POST", "/logout", Cookie=session)
        self.assertEqual(self.call("GET", "/api/alerts", Cookie=session).status, 401)

    def test_lockout_after_five_failures(self):
        statuses = [self.login("wrong").status for _ in range(5)]
        self.assertEqual(statuses, [401] * 5)
        self.assertEqual(self.login("correct-horse-battery").status, 429)
