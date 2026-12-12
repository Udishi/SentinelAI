"""Login sessions for the dashboard and an API key for event senders."""
import getpass, hashlib, hmac, html, json, os, secrets, threading, time
from dataclasses import asdict
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .api import MAX_BODY, make_handler
from .dashboard import CSP
from .scanner import scan
from .explain import IncidentExplainer, OpenAICompatibleClient, TemplateLLM
from .ml import analyse
from .soc import respond, simulate
from .purple import evaluate
from .guardian import (GuardianError, list_assets, org_for, register_asset, scan_asset, scan_detail, scan_history,
                       set_monitoring, verify_asset)
from . import investigate
from .story import graph, review, storyline
from .tuning import approve, current_rule, overview, test_change
from .insights import add_feedback, explain_alert, feedback_summary

SESSION_SECONDS, MAX_ATTEMPTS, LOCK_SECONDS = 3600, 5, 300
PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign in to SentinelAI</title>
<link rel="stylesheet" href="/dashboard/style.css"></head><body><form class="login" method="post" action="/login">
<h1>SentinelAI</h1><p role="alert">{message}</p>
<label>Username <input name="username" autocomplete="username" required autofocus></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<button>Sign in</button></form></body></html>"""


def _hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def create_user(path, username, password):
    if not username or len(password) < 10:
        raise ValueError("username required; password needs 10+ characters")
    salt = secrets.token_bytes(16)
    Path(path).write_text(json.dumps({"username": username, "salt": salt.hex(),
        "hash": _hash(password, salt), "api_key": secrets.token_urlsafe(32)}), encoding="utf-8")


class Auth:
    def __init__(self, path):
        self.user = json.loads(Path(path).read_text(encoding="utf-8"))
        self.sessions, self.attempts, self.lock = {}, {}, threading.Lock()

    def allow_attempt(self, ip):
        with self.lock:
            now = time.monotonic()
            recent = [t for t in self.attempts.get(ip, []) if now - t < LOCK_SECONDS]
            allowed = len(recent) < MAX_ATTEMPTS
            self.attempts[ip] = recent + [now] if allowed else recent
            return allowed

    def login(self, ip, username, password):
        digest = _hash(password, bytes.fromhex(self.user["salt"]))  # always hash: no timing hint
        good = hmac.compare_digest(digest, self.user["hash"])
        if not (good and username == self.user["username"]):
            return None
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.attempts.pop(ip, None)
            self.sessions[token] = time.monotonic() + SESSION_SECONDS
        return token

    def token(self, headers):
        try:
            morsel = SimpleCookie(headers.get("Cookie", "")).get("session")
        except CookieError:
            return ""
        return morsel.value if morsel else ""

    def signed_in(self, headers):
        return self.sessions.get(self.token(headers), 0) > time.monotonic()


def make_secure_handler(pipeline, auth):
    class Secure(make_handler(pipeline)):
        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def _redirect(self, where, cookie=None):
            self.send_response(303)
            self.send_header("Location", where)
            if cookie is not None:
                self.send_header("Set-Cookie", f"session={cookie}; HttpOnly; SameSite=Strict; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _page(self, status, message=""):
            body = PAGE.format(message=html.escape(message)).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            path = urlparse(self.path).path
            if path == "/login":
                return self._page(200)
            if path in ("/health", "/dashboard/style.css", "/dashboard/inter-400.woff2", "/dashboard/inter-600.woff2") or auth.signed_in(self.headers):
                if path in ("/api/guardian/history", "/api/guardian/run", "/api/investigate/history"):
                    query = parse_qs(urlparse(self.path).query)
                    try:
                        who = auth.user["username"]
                        number = query.get("id", [""])[0]
                        if path == "/api/investigate/history":
                            return self._send(200, {"messages": investigate.history(pipeline.storage, number)})
                        org = org_for(pipeline.storage, who)
                        if path == "/api/guardian/run":
                            return self._send(200, scan_detail(pipeline.storage, org, who, number))
                        return self._send(200, {"runs": scan_history(pipeline.storage, org, who)})
                    except (ValueError, TypeError) as exc:
                        return self._send(400, {"error": str(exc)})
                if path == "/api/me":
                    return self._send(200, {"username": auth.user["username"]})
                if path == "/api/guardian/assets":
                    try:
                        who = auth.user["username"]
                        return self._send(200, {"assets": list_assets(pipeline.storage, org_for(pipeline.storage, who), who)})
                    except GuardianError as exc:
                        return self._send(403, {"error": str(exc)})
                if path == "/api/graph":
                    return self._send(200, graph(pipeline.storage))
                if path == "/api/story":
                    entity = parse_qs(urlparse(self.path).query).get("entity", [""])[0][:300]
                    return self._send(200, storyline(pipeline.storage, entity))
                if path == "/api/rules":
                    return self._send(200, overview(pipeline.storage))
                if path == "/api/feedback":
                    return self._send(200, {"rules": feedback_summary(pipeline.storage)})
                if path == "/api/evidence":
                    wanted = parse_qs(urlparse(self.path).query).get("id", [""])[0]
                    if not (wanted.isdigit() and len(wanted) < 12):
                        return self._send(400, {"error": "bad alert id"})
                    try:
                        return self._send(200, explain_alert(pipeline.storage, int(wanted)))
                    except ValueError as exc:
                        return self._send(404, {"error": str(exc)})
                if path == "/api/ml":
                    return self._send(200, {"sources": analyse(pipeline.storage.list_alerts(500))})
                if path == "/api/explain":
                    wanted = parse_qs(urlparse(self.path).query).get("id", [""])[0]
                    found = pipeline.storage.get_alerts([int(wanted)]) if wanted.isdigit() else []
                    if not found:
                        return self._send(404, {"error": "alert not found"})
                    llm = OpenAICompatibleClient.from_env() if os.getenv("SENTINELAI_LLM_API_KEY") else TemplateLLM()
                    return self._send(200, asdict(IncidentExplainer(llm).explain(list(found.values() if isinstance(found, dict) else found)[0])))
                return super().do_GET()
            if path.startswith("/api/"):
                return self._send(401, {"error": "sign in required"})
            self._redirect("/login")

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return b""
            return self.rfile.read(length) if 0 < length <= MAX_BODY else b""

        def do_POST(self):  # noqa: N802
            path = urlparse(self.path).path
            if path == "/api/events":
                sent = self.headers.get("X-API-Key", "").encode()
                if hmac.compare_digest(sent, auth.user["api_key"].encode()):
                    return super().do_POST()
                self._body()
                return self._send(401, {"error": "valid X-API-Key required"})
            if path in ("/api/scan", "/api/simulate", "/api/respond", "/api/evaluate", "/api/feedback", "/api/tune", "/api/review", "/api/guardian", "/api/investigate"):
                raw = self._body()
                if not auth.signed_in(self.headers):
                    return self._send(401, {"error": "sign in required"})
                if self.headers.get("Content-Type") != "application/json":
                    return self._send(415, {"error": "JSON required"})
                try:
                    data = json.loads(raw)
                    if path == "/api/simulate":
                        return self._send(200, simulate(pipeline))
                    if path == "/api/feedback":
                        return self._send(200, add_feedback(pipeline.storage, data["id"], data["verdict"], auth.user["username"]))
                    if path == "/api/investigate":
                        who = auth.user["username"]
                        if data["action"] == "ask":
                            return self._send(200, investigate.answer(pipeline, data["id"], data["question"], who))
                        if data["action"] == "rate":
                            return self._send(200, investigate.rate(pipeline.storage, data["id"], data["rating"], who))
                        return self._send(400, {"error": "unknown action"})
                    if path == "/api/guardian":
                        who, st = auth.user["username"], pipeline.storage
                        org, action = org_for(st, who), data["action"]
                        if action == "register":
                            return self._send(200, register_asset(st, org, who, data["domain"], str(data.get("name", ""))))
                        if action == "verify":
                            return self._send(200, verify_asset(st, org, who, data["id"]))
                        if action == "scan":
                            return self._send(200, scan_asset(st, org, who, data["id"]))
                        if action == "monitoring":
                            return self._send(200, set_monitoring(st, org, who, data["id"], data["enabled"], data.get("minutes", 1440)))
                        return self._send(400, {"error": "unknown action"})
                    if path == "/api/review":
                        return self._send(200, review(pipeline.storage, data["key"], data["verdict"], auth.user["username"]))
                    if path == "/api/tune":
                        if data.get("approve") is True:
                            return self._send(200, approve(pipeline, data["threshold"], data["window"], auth.user["username"]))
                        return self._send(200, test_change(pipeline.storage, data["threshold"], data["window"]))
                    if path == "/api/evaluate":
                        current = evaluate(*current_rule(pipeline.storage))
                        proposed = evaluate(data["threshold"], data["window"], data["ml"])
                        return self._send(200, {"current": current, "proposed": proposed})
                    if path == "/api/respond":
                        who = auth.user["username"]
                        return self._send(200, respond(pipeline.incidents, data["id"], data["action"], data["value"], who))
                    return self._send(200, scan(str(data["url"])[:300]))
                except (ValueError, KeyError, TypeError) as exc:
                    return self._send(400, {"error": str(exc)})
            form = parse_qs(self._body().decode("utf-8", "replace"))
            if path == "/logout":
                auth.sessions.pop(auth.token(self.headers), None)
                return self._redirect("/login", "")
            if path != "/login":
                return self._send(404, {"error": "not found"})
            ip = self.client_address[0]
            if not auth.allow_attempt(ip):
                return self._page(429, "Too many attempts. Wait 5 minutes.")
            name = form.get("username", [""])[0][:256]
            token = auth.login(ip, name, form.get("password", [""])[0])
            if token:
                return self._redirect("/", token)
            # SentinelAI monitors its own login: failures become security events.
            pipeline.ingest({"source": "sentinelai-login", "event_type": "auth_failure",
                             "src_ip": ip, "user": name, "message": "Failed dashboard login"})
            self._page(401, "Wrong username or password.")

    return Secure


if __name__ == "__main__":
    name = input("Choose a username: ").strip()
    password = getpass.getpass("Choose a password (10+ characters, hidden while typing): ")
    create_user("users.json", name, password)
    print("Saved users.json. Keep it private.")
