"""Risk scoring.

Severity answers "how bad is this kind of activity?" (set by the rule).
Risk answers "how much should an analyst worry about this specific alert?"
(severity plus context).

The score is a transparent sum of documented points, capped at 100:

    base          severity: low=10, medium=40, high=70, critical=90
    intel         +20 scaled by the highest threat-intel confidence (0-100)
    anomaly       +2 per anomaly-score point, capped at +10
    repetition    +5 when a brute-force alert covers 10 or more failures

Levels: >=80 critical, >=60 high, >=35 medium, otherwise low.

Every point comes from a visible rule, so each score can be explained to an
analyst. The weights are judgement calls, not measured values. They should be
tuned against labelled incidents before anyone relies on them.
"""

from __future__ import annotations

from typing import Any, Dict

from .models import Alert

BASE_POINTS = {"low": 10, "medium": 40, "high": 70, "critical": 90}
INTEL_MAX_POINTS = 20
ANOMALY_POINTS_PER_UNIT = 2
ANOMALY_MAX_POINTS = 10
REPEAT_THRESHOLD = 10
REPEAT_POINTS = 5


def _level(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


class RiskScorer:
    def score(self, alert: Alert) -> Dict[str, Any]:
        points = BASE_POINTS[alert.severity]
        breakdown = {"severity": points}

        intel = (alert.event.get("raw") or {}).get("threat_intel", [])
        top_confidence = max((int(m.get("confidence", 0)) for m in intel), default=0)
        if top_confidence:
            intel_points = round(INTEL_MAX_POINTS * top_confidence / 100)
            points += intel_points
            breakdown["intel"] = intel_points

        anomaly = alert.triage.get("anomaly_score")
        if isinstance(anomaly, (int, float)) and anomaly > 0:
            anomaly_points = min(round(anomaly * ANOMALY_POINTS_PER_UNIT), ANOMALY_MAX_POINTS)
            points += anomaly_points
            breakdown["anomaly"] = anomaly_points

        failures = alert.triage.get("failed_attempts", 0)
        if isinstance(failures, int) and failures >= REPEAT_THRESHOLD:
            points += REPEAT_POINTS
            breakdown["repetition"] = REPEAT_POINTS

        risk = min(points, 100)
        return {"risk_score": risk, "risk_level": _level(risk), "risk_breakdown": breakdown}
