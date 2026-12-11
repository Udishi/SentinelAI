"""Evidence-backed alert explanations and analyst feedback."""
import json
from datetime import datetime, timezone

from .governance import require_human_actor
from .ml import analyse

VERDICTS = ("true_positive", "false_positive", "needs_investigation")

# rule: (confidence, severity rationale, missing evidence, alternative explanations)
KNOWLEDGE = {
    "R-AUTH-001": ("low", "One failed login is routine.", "Whether a successful login followed.", "Mistyped or expired password."),
    "R-AUTH-002": ("medium", "Many failures quickly suggest password guessing.", "Whether any attempt succeeded.", "A script with an old password, or many users behind one IP."),
    "R-PROC-001": ("medium", "Credential dumping tools expose passwords.", "Process tree, file hash and who ran it.", "Authorised security testing, or text that only mentions the tool."),
    "R-PROC-002": ("medium", "Encoding can hide what a command does.", "The decoded command and parent process.", "Legitimate management software."),
    "R-FILE-001": ("medium", "The shadow file holds password hashes.", "Which process read it and whether it succeeded.", "Backup or audit job."),
    "R-PRIV-001": ("low", "Privilege changes widen what an account can do.", "A change ticket or approval.", "Approved administration."),
}


def failure_ids(storage, src_ip, upto, at, window=300):
    """IDs of the failed logins from this source in the window ending at this event."""
    with storage.lock:
        rows = storage.conn.execute(
            "SELECT id, at FROM events WHERE src_ip = ? AND event_type = 'auth_failure' AND id <= ?"
            " ORDER BY id DESC LIMIT 200", (src_ip, upto)).fetchall()
    end = datetime.fromisoformat(at)
    return sorted(r["id"] for r in rows if 0 <= (end - datetime.fromisoformat(r["at"])).total_seconds() <= window)


def explain_alert(storage, alert_id):
    alert = storage.get_alerts([alert_id]).get(alert_id)
    if alert is None:
        raise ValueError("alert not found")
    ids = alert.triage.get("evidence_event_ids", [])
    marks = ",".join("?" * len(ids))
    with storage.lock:
        events = storage.conn.execute(f"SELECT id, at FROM events WHERE id IN ({marks})", ids).fetchall() if ids else []
        verdict = storage.conn.execute("SELECT verdict, analyst, at FROM feedback WHERE alert_id = ? ORDER BY id DESC",
                                       (alert_id,)).fetchone()
    confidence, why, missing, other = KNOWLEDGE.get(alert.rule_id, ("low", "No rationale recorded.", "Unknown.", "Unknown."))
    intel = (alert.event.get("raw") or {}).get("threat_intel", [])
    source = alert.event.get("src_ip")
    ml = next((s for s in analyse(storage.list_alerts(500)) if s["ip"] == source), None)
    return {
        "rule": f"{alert.rule_id}: {alert.title}",
        "events": [f"Event {e['id']} at {e['at']}" for e in events] or ["Not recorded (alert predates event storage)"],
        "indicators": [f"Source {source or 'unknown'}, user {alert.event.get('user') or 'unknown'}"]
                      + [f"Threat feed match: {m.get('category')}" for m in intel] + (ml["reasons"] if ml else []),
        "ml_score": f"{ml['score']} (how unusual, NOT the chance it is malicious)" if ml else "Not available",
        "confidence": "high" if intel and confidence == "medium" else confidence,
        "severity_rationale": why, "missing_evidence": missing, "alternatives": other,
        "verdict": dict(verdict) if verdict else None,
    }


def add_feedback(storage, alert_id, verdict, analyst):
    require_human_actor(analyst)
    alert_id = int(alert_id)
    if verdict not in VERDICTS or alert_id not in storage.get_alerts([alert_id]):
        raise ValueError("unknown alert or verdict")
    with storage.lock, storage.conn:
        storage.conn.execute("INSERT INTO feedback (alert_id, verdict, analyst, at) VALUES (?, ?, ?, ?)",
                             (alert_id, verdict, analyst, datetime.now(timezone.utc).isoformat()))
    return {"ok": True}


def feedback_summary(storage):
    """Latest verdict per alert, grouped by rule. History is never overwritten."""
    with storage.lock:
        rows = storage.conn.execute(
            "SELECT a.rule_id, f.verdict, COUNT(*) AS n FROM feedback f JOIN alerts a ON a.id = f.alert_id"
            " WHERE f.id IN (SELECT MAX(id) FROM feedback GROUP BY alert_id) GROUP BY a.rule_id, f.verdict").fetchall()
    rules = {}
    for r in rows:
        rules.setdefault(r["rule_id"], dict.fromkeys(VERDICTS, 0))[r["verdict"]] = r["n"]
    out = []
    for rule, c in sorted(rules.items()):
        decided = c["true_positive"] + c["false_positive"]
        out.append({"rule": rule, **c, "precision": round(c["true_positive"] / decided, 2) if decided else None,
                    "review_rule": c["false_positive"] >= 3 and c["false_positive"] * 2 >= decided})
    return out
