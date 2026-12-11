"""Investigation reports.

A report gathers one incident's facts into a single document: the summary,
the alerts with their evidence, the audit timeline, and recommendations.

Reports are read-only. Building one never changes the incident.
Alert text comes from untrusted logs, so Markdown output escapes it and
truncates long values.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from .incidents import IncidentError
from .recommendations import recommend

MAX_MESSAGE = 300
_MD_SPECIAL = set("\\`*_{}[]()#+-.!|<>~")
RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_incident_report(pipeline, incident_id: int) -> Dict[str, Any]:
    if pipeline.incidents is None:
        raise IncidentError("incident management is disabled")
    detail = pipeline.incidents.get(incident_id)  # raises IncidentError if missing
    incident = detail["incident"]
    stored = pipeline.storage.get_alerts(detail["alert_ids"])

    alerts: List[Dict[str, Any]] = []
    for alert_id in detail["alert_ids"]:
        alert = stored.get(alert_id)
        if alert is None:
            continue
        event = alert.event
        alerts.append({
            "id": alert.id,
            "rule_id": alert.rule_id,
            "title": alert.title,
            "severity": alert.severity,
            "risk_level": alert.triage.get("risk_level", "low"),
            "risk_score": alert.triage.get("risk_score"),
            "created_at": alert.created_at,
            "source": event.get("source"),
            "src_ip": event.get("src_ip"),
            "user": event.get("user"),
            "message": (event.get("message") or "")[:MAX_MESSAGE],
            "threat_intel": (event.get("raw") or {}).get("threat_intel", []),
        })

    max_risk = max((a["risk_level"] for a in alerts), key=lambda r: RISK_ORDER.get(r, -1), default="low")
    return {
        "generated_at": _now(),
        "incident": {
            "id": incident["id"],
            "title": incident["title"],
            "status": incident["status"],
            "severity": incident["severity"],
            "entity": incident["entity_key"],
            "assignee": incident["assignee"],
            "created_at": incident["created_at"],
            "updated_at": incident["updated_at"],
        },
        "summary": {
            "alert_count": len(alerts),
            "max_risk_level": max_risk,
            "rules_triggered": sorted({a["rule_id"] for a in alerts}),
        },
        "alerts": alerts,
        "timeline": detail["timeline"],
        "disposition": incident.get("disposition", "undetermined"),
        "human_review_required": True,
        "recommendations": recommend(alerts, max_risk),
        "note": (
            "Generated from recorded alerts and analyst actions. Findings are "
            "indications for investigation, not confirmed conclusions."
        ),
    }


def _md(value: Any) -> str:
    """Escape a value for a Markdown table or line so logs cannot format the report."""
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    return "".join("\\" + ch if ch in _MD_SPECIAL else ch for ch in text)


def render_markdown(report: Dict[str, Any]) -> str:
    inc = report["incident"]
    lines = [
        f"# Investigation report: incident {inc['id']}",
        "",
        f"- **Title:** {_md(inc['title'])}",
        f"- **Status:** {_md(inc['status'])}",
        f"- **Severity:** {_md(inc['severity'])}",
        f"- **Entity:** {_md(inc['entity'])}",
        f"- **Assignee:** {_md(inc['assignee'] or 'unassigned')}",
        f"- **Generated:** {_md(report['generated_at'])}",
        "",
        "## Summary",
        "",
        f"{report['summary']['alert_count']} alert(s) across rules "
        f"{_md(', '.join(report['summary']['rules_triggered']) or 'none')}. "
        f"Highest risk level: {_md(report['summary']['max_risk_level'])}.",
        "",
        "## Alerts",
        "",
        "| ID | Rule | Severity | Risk | Time | Source | Message |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in report["alerts"]:
        lines.append(
            f"| {a['id']} | {_md(a['rule_id'])} | {_md(a['severity'])} | "
            f"{_md(a['risk_level'])} | {_md(a['created_at'])} | "
            f"{_md(a['src_ip'] or a['user'] or '-')} | {_md(a['message'])} |"
        )
    lines += ["", "## Recommendations", ""]
    if not report["recommendations"]:
        lines.append("No recommendations for the recorded alerts.")
    for i, rec in enumerate(report["recommendations"], 1):
        evidence = ", ".join(str(x) for x in rec["evidence_alert_ids"]) or "none"
        lines.append(
            f"{i}. **[{_md(rec['urgency'])}]** {_md(rec['action'])} "
            f"_(reason: {_md(rec['reason'])}; evidence alerts: {_md(evidence)})_"
        )
    lines += ["", "## Timeline", "", "| Time | Actor | Action | Detail |", "|---|---|---|---|"]
    for t in report["timeline"]:
        lines.append(f"| {_md(t['at'])} | {_md(t['actor'])} | {_md(t['action'])} | {_md(t['detail'])} |")
    lines += ["", "---", "", _md(report["note"]), ""]
    return "\n".join(lines)
