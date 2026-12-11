"""Minimal HTTP API using only the standard library.

POST /api/events   -> ingest one event (JSON object)
GET  /api/alerts   -> list recent alerts
GET  /health       -> liveness
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .dashboard import CSP, STATIC_FILES, build_summary, read_static
from .incidents import IncidentError
from .reports import build_incident_report, render_markdown
from .pipeline import Pipeline
from .storage import Storage

MAX_BODY = 64 * 1024  # 64 KiB


def make_handler(pipeline: Pipeline):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: dict) -> None:
            payload = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            if url.path == "/health":
                return self._send(200, {"status": "ok"})
            if url.path == "/api/alerts":
                try:
                    limit = int(parse_qs(url.query).get("limit", ["100"])[0])
                except ValueError:
                    return self._send(400, {"error": "limit must be an integer"})
                limit = max(1, min(limit, 500))
                alerts = pipeline.storage.list_alerts(limit)
                return self._send(200, {"alerts": [a.__dict__ for a in alerts]})
            if url.path == "/api/summary":
                return self._send(200, build_summary(pipeline))
            if url.path == "/api/incidents" or url.path.startswith("/api/incidents/"):
                return self._incidents(url)
            if url.path in STATIC_FILES:
                return self._static(url.path)
            self._send(404, {"error": "not found"})

        def _static(self, path: str) -> None:
            filename, content_type = STATIC_FILES[path]
            payload = read_static(filename)
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(payload)

        def _send_text(self, status: int, text: str, content_type: str) -> None:
            payload = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Disposition", "inline")
            self.end_headers()
            self.wfile.write(payload)

        def _incidents(self, url) -> None:
            """Read-only incident endpoints. Changing incidents needs the Python API."""
            manager = pipeline.incidents
            if manager is None:
                return self._send(404, {"error": "incident management is disabled"})
            parts = [p for p in url.path.split("/") if p]  # ["api", "incidents", ...]
            try:
                if len(parts) == 2:
                    query = parse_qs(url.query)
                    status = query.get("status", [None])[0]
                    try:
                        limit = int(query.get("limit", ["50"])[0])
                    except ValueError:
                        return self._send(400, {"error": "limit must be an integer"})
                    return self._send(200, {"incidents": manager.list(status=status, limit=limit)})
                if len(parts) == 3 and parts[2].isdigit():
                    return self._send(200, manager.get(int(parts[2])))
                if len(parts) == 4 and parts[2].isdigit() and parts[3] == "report":
                    report = build_incident_report(pipeline, int(parts[2]))
                    if parse_qs(url.query).get("format", ["json"])[0] == "markdown":
                        return self._send_text(200, render_markdown(report), "text/markdown; charset=utf-8")
                    return self._send(200, report)
            except IncidentError as exc:
                return self._send(404 if "not found" in str(exc) else 400, {"error": str(exc)})
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if urlparse(self.path).path != "/api/events":
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._send(400, {"error": "bad Content-Length"})
            if length <= 0 or length > MAX_BODY:
                return self._send(413 if length > MAX_BODY else 400, {"error": "invalid body size"})
            try:
                data = json.loads(self.rfile.read(length))
                alerts = pipeline.ingest(data)
            except (ValueError, json.JSONDecodeError) as exc:
                return self._send(400, {"error": str(exc)})
            self._send(201, {"alerts_created": len(alerts), "alert_ids": [a.id for a in alerts]})

        def log_message(self, fmt, *args):  # keep default stderr logging quiet in tests
            return

    return Handler


def serve(host: str = "127.0.0.1", port: int = 8000, db_path: str = "sentinelai.db") -> None:
    from .incidents import IncidentManager
    from .rules import BruteForceDetector
    from pathlib import Path
    from .auth import Auth, make_secure_handler
    if not Path("users.json").exists():
        raise SystemExit("No account yet. Run: python -m sentinelai.auth")
    from .threat_intel import Enricher, ThreatIntel
    feed = Path(__file__).with_name("threat_feed.json")
    storage = Storage(db_path)
    pipeline = Pipeline(storage, detectors=[BruteForceDetector(threshold=5, window_seconds=300)], incidents=IncidentManager(storage), enricher=Enricher(ThreatIntel.from_file(str(feed))))
    from .tuning import apply
    apply(pipeline)  # use the latest approved rule version
    server = ThreadingHTTPServer((host, port), make_secure_handler(pipeline, Auth("users.json")))
    print(f"SentinelAI listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    serve()
