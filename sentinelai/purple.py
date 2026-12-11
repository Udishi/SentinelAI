"""Detection evaluation on synthetic scenarios. In memory only; attacks nothing."""
import random
from datetime import datetime, timedelta, timezone

from .ml import analyse
from .pipeline import Pipeline
from .rules import BruteForceDetector
from .storage import Storage

BASE = datetime(2026, 1, 15, 3, 0, tzinfo=timezone.utc)


def _events(rng, count, gap, kind, ip="192.0.2.10", user="alice", message="", many_users=False):
    at, out = BASE, []
    for n in range(count):
        out.append({"source": "purple", "event_type": kind, "src_ip": ip, "message": message,
                    "user": f"user{n}" if many_users else user, "timestamp": at.isoformat()})
        at += timedelta(seconds=rng.randint(*gap))
    return out


# name: (is it an attack?, generator)
SCENARIOS = {
    "Brute force": (True, lambda r: _events(r, r.randint(6, 20), (1, 20), "auth_failure")),
    "Password spraying": (True, lambda r: _events(r, r.randint(8, 20), (400, 900), "auth_failure", many_users=True)),
    "Login from bad IP": (True, lambda r: _events(r, 1, (1, 1), "auth_success", ip="203.0.113.9")),
    "Privilege escalation": (True, lambda r: _events(r, 1, (1, 1), "file", message="read /etc/shadow")),
    "Unusual data access": (True, lambda r: _events(r, r.randint(50, 80), (1, 3), "file", message="read customer record")),
    "Suspicious connection": (True, lambda r: _events(r, 5, (30, 60), "network", message="outbound to 198.51.100.23:4444")),
    "Mistyped password": (False, lambda r: _events(r, r.randint(1, 3), (5, 60), "auth_failure")),
    "Normal login": (False, lambda r: _events(r, 1, (1, 1), "auth_success")),
    "Approved admin change": (False, lambda r: _events(r, 1, (1, 1), "privilege_change", user="admin")),
    "Office behind one IP": (False, lambda r: _events(r, r.randint(3, 8), (10, 90), "auth_failure", many_users=True)),
}


def _detect(events, threshold, window, use_ml):
    """Return (events needed, simulated seconds) at first detection, or None."""
    storage = Storage(":memory:")
    try:
        pipeline = Pipeline(storage, detectors=[BruteForceDetector(threshold=threshold, window_seconds=window)])
        seen = []
        for number, event in enumerate(events, 1):
            seen += pipeline.ingest(event)
            # A single failed login (R-AUTH-001) is information, not a detection.
            hit = any(a.rule_id != "R-AUTH-001" for a in seen)
            if hit or (use_ml and any(s["unusual"] for s in analyse(seen))):
                started = datetime.fromisoformat(events[0]["timestamp"])
                return number, int((datetime.fromisoformat(event["timestamp"]) - started).total_seconds())
        return None
    finally:
        storage.conn.close()


def evaluate(threshold=5, window=300, use_ml=False, runs=20, seed=1):
    threshold, window, runs, seed = int(threshold), int(window), int(runs), int(seed)
    if not (2 <= threshold <= 50 and 60 <= window <= 3600 and 1 <= runs <= 30):
        raise ValueError("threshold 2-50, window 60-3600 seconds, runs 1-30")
    matrix = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    rows = []
    for name, (attack, make) in SCENARIOS.items():
        rng = random.Random(f"{seed}:{name}")
        hits = [h for h in (_detect(make(rng), threshold, window, bool(use_ml)) for _ in range(runs)) if h]
        matrix["tp" if attack else "fp"] += len(hits)
        matrix["fn" if attack else "tn"] += runs - len(hits)
        average = lambda i: round(sum(h[i] for h in hits) / len(hits), 1) if hits else None
        rows.append({"scenario": name, "attack": attack, "detected": len(hits), "runs": runs,
                     "events": average(0), "seconds": average(1)})
    share = lambda a, b: round(a / (a + b), 3) if a + b else 0
    return {"matrix": matrix, "recall": share(matrix["tp"], matrix["fn"]), "precision": share(matrix["tp"], matrix["fp"]),
            "false_positive_rate": share(matrix["fp"], matrix["tn"]), "scenarios": rows}
