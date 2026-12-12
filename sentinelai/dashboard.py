"""Dashboard support: a summary endpoint and a static single-page UI.

Security choices:
* Only files in the whitelist below can be served. Lookup uses the exact URL
  path, so requests like /dashboard/../api.py get a 404 and cannot escape the
  static folder.
* The page has no inline scripts or styles. The Content-Security-Policy header
  allows only same-origin files, so injected script would be blocked.
* The browser code writes data with textContent, never innerHTML, so alert
  text taken from logs is shown as plain text and cannot run as HTML.
"""

from __future__ import annotations

import os
from collections import Counter
from typing import Any, Dict

from .incidents import ACTIVE_STATUSES, STATUSES

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/dashboard/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/dashboard/style.css": ("style.css", "text/css; charset=utf-8"),
    "/dashboard/graph.js": ("graph.js", "application/javascript; charset=utf-8"),
    "/dashboard/cytoscape.min.js": ("cytoscape.min.js", "application/javascript; charset=utf-8"),
    "/dashboard/icons.svg": ("icons.svg", "image/svg+xml"),
    "/dashboard/inter-400.woff2": ("inter-400.woff2", "font/woff2"),
    "/dashboard/inter-600.woff2": ("inter-600.woff2", "font/woff2"),
}

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
)

RISK_LEVELS = ("low", "medium", "high", "critical")
SUMMARY_WINDOW = 500  # the summary covers the most recent alerts only


def read_static(filename: str) -> bytes:
    with open(os.path.join(STATIC_DIR, filename), "rb") as fh:
        return fh.read()


def _entity(event: Dict[str, Any]) -> str:
    return event.get("src_ip") or event.get("user") or "-"


def build_summary(pipeline) -> Dict[str, Any]:
    """Counts and top risks for the dashboard cards. Read-only."""
    alerts = pipeline.storage.list_alerts(SUMMARY_WINDOW)
    by_severity = Counter(a.severity for a in alerts)
    by_risk = Counter(a.triage.get("risk_level") for a in alerts)

    ranked = sorted(
        (a for a in alerts if isinstance(a.triage.get("risk_score"), int)),
        key=lambda a: a.triage["risk_score"],
        reverse=True,
    )[:5]
    top_risks = [
        {
            "id": a.id,
            "title": a.title,
            "risk_level": a.triage.get("risk_level", "low"),
            "risk_score": a.triage["risk_score"],
            "entity": _entity(a.event),
        }
        for a in ranked
    ]

    incident_by_status = {s: 0 for s in STATUSES}
    open_incidents = 0
    if pipeline.incidents is not None:
        for incident in pipeline.incidents.list(limit=SUMMARY_WINDOW):
            incident_by_status[incident["status"]] += 1
        open_incidents = sum(incident_by_status[s] for s in ACTIVE_STATUSES)

    return {
        "window": SUMMARY_WINDOW,
        "alert_total": len(alerts),
        "by_severity": {s: by_severity.get(s, 0) for s in ("low", "medium", "high", "critical")},
        "by_risk_level": {r: by_risk.get(r, 0) for r in RISK_LEVELS},
        "incident_by_status": incident_by_status,
        "open_incidents": open_incidents,
        "top_risks": top_risks,
    }
