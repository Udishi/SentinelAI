"""Heuristic triage. Scores an alert from its severity and context.
Threat-intel matches raise the score. No external calls are made."""

from __future__ import annotations

from typing import Any, Dict, Protocol

from .models import Alert, SEVERITIES


class Triager(Protocol):
    def triage(self, alert: Alert) -> Dict[str, Any]: ...


class HeuristicTriager:
    """Deterministic scoring. Documented so the logic can be explained in an interview."""

    INTEL_BONUS_THRESHOLD = 70  # indicators at or above this confidence raise the score
    INTEL_BONUS = 15

    def triage(self, alert: Alert) -> Dict[str, Any]:
        score = (SEVERITIES.index(alert.severity) + 1) * 25
        if alert.event.get("src_ip"):
            score += 5
        intel = (alert.event.get("raw") or {}).get("threat_intel", [])
        if any(m.get("confidence", 0) >= self.INTEL_BONUS_THRESHOLD for m in intel):
            score += self.INTEL_BONUS
        score = min(score, 100)
        if score >= 75:
            priority = "p1"
        elif score >= 50:
            priority = "p2"
        else:
            priority = "p3"
        return {
            "score": score,
            "priority": priority,
            "intel_matches": len(intel),
            "triager": "heuristic-v2",
        }
