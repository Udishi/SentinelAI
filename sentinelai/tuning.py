"""Tune the brute-force rule: test, then a human approves a new version."""
import json
from datetime import datetime, timezone

from .governance import require_human_actor
from .insights import failure_ids, feedback_summary
from .models import Event
from .purple import evaluate
from .rules import BruteForceDetector


def current_rule(storage):
    with storage.lock:
        row = storage.conn.execute("SELECT threshold, window FROM rule_versions ORDER BY id DESC LIMIT 1").fetchone()
    return (row["threshold"], row["window"]) if row else (5, 300)


def apply(pipeline):
    detector = BruteForceDetector(*current_rule(pipeline.storage))
    with pipeline._detect_lock:
        pipeline.detectors = [d for d in pipeline.detectors if not isinstance(d, BruteForceDetector)] + [detector]


def replay(storage, threshold, window):
    """Re-run stored failed logins and compare with the alerts you have judged. Changes nothing."""
    with storage.lock:
        rows = storage.conn.execute("SELECT id, event_json FROM events WHERE event_type = 'auth_failure'"
                                    " ORDER BY id DESC LIMIT 5000").fetchall()[::-1]
        judged = storage.conn.execute(
            "SELECT a.triage_json, f.verdict FROM feedback f JOIN alerts a ON a.id = f.alert_id"
            " WHERE a.rule_id = 'R-AUTH-002' AND f.id IN (SELECT MAX(id) FROM feedback GROUP BY alert_id)").fetchall()
    detector, fired = BruteForceDetector(threshold, window), []
    for row in rows:
        event = Event(**json.loads(row["event_json"]))
        if detector.observe(event) is not None:
            fired.append(set(failure_ids(storage, event.src_ip, row["id"], event.timestamp, window)))
    result = {"events": len(rows), "alerts": len(fired), "true_kept": 0, "true_lost": 0,
              "false_removed": 0, "false_kept": 0}
    for row in judged:
        ids = set(json.loads(row["triage_json"]).get("evidence_event_ids", []))
        if not ids or row["verdict"] == "needs_investigation":
            continue
        hit = any(ids & f for f in fired)
        if row["verdict"] == "true_positive":
            result["true_kept" if hit else "true_lost"] += 1
        else:
            result["false_kept" if hit else "false_removed"] += 1
    return result


def test_change(storage, threshold, window):
    threshold, window = int(threshold), int(window)
    synthetic = evaluate(threshold, window)  # also validates the ranges
    now = current_rule(storage)
    keep = ("recall", "precision", "false_positive_rate")
    return {"threshold": threshold, "window": window,
            "history": {"current": replay(storage, *now), "candidate": replay(storage, threshold, window)},
            "synthetic": {"current": {k: evaluate(*now)[k] for k in keep},
                          "candidate": {k: synthetic[k] for k in keep}}}


def approve(pipeline, threshold, window, who):
    require_human_actor(who)
    report = test_change(pipeline.storage, threshold, window)  # evidence is saved with the version
    with pipeline.storage.lock, pipeline.storage.conn:
        pipeline.storage.conn.execute(
            "INSERT INTO rule_versions (threshold, window, approved_by, at, report) VALUES (?, ?, ?, ?, ?)",
            (report["threshold"], report["window"], who, datetime.now(timezone.utc).isoformat(), json.dumps(report)))
    apply(pipeline)
    return report


def overview(storage):
    threshold, window = current_rule(storage)
    with storage.lock:
        versions = [dict(r) for r in storage.conn.execute(
            "SELECT id, threshold, window, approved_by, at FROM rule_versions ORDER BY id DESC LIMIT 20")]
    noisy = any(r["rule"] == "R-AUTH-002" and r["review_rule"] for r in feedback_summary(storage))
    return {"threshold": threshold, "window": window, "versions": versions,
            "suggested_threshold": min(50, threshold + 2) if noisy else None}
