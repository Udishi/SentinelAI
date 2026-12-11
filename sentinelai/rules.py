"""Deterministic detection rules.

Two kinds of rule live here:

* Stateless rules look at one event at a time (for example, a known attack
  tool name appearing in a message).
* Stateful detectors remember recent events (for example, many failed logins
  from one IP). They use the EVENT's timestamp, not the wall clock, so the
  same input always produces the same alerts. That makes them testable and
  reproducible.

Every rule is plain Python with no randomness and no external calls.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Deque, Dict, List, Optional

from .models import Alert, Event


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    matches: Callable[[Event], bool]


def _message(e: Event) -> str:
    return e.message.lower()


def _failed_login(e: Event) -> bool:
    return e.event_type == "auth_failure"


def _credential_dumping_tool(e: Event) -> bool:
    msg = _message(e)
    return "mimikatz" in msg or "sekurlsa" in msg


# Matches "powershell ... -enc <data>" and "-encodedcommand", which attackers use
# to hide commands from simple log search.
_ENCODED_POWERSHELL = re.compile(r"powershell.*\s-(enc|encodedcommand)\b")


def _encoded_powershell(e: Event) -> bool:
    return _ENCODED_POWERSHELL.search(_message(e)) is not None


def _shadow_file_access(e: Event) -> bool:
    return "/etc/shadow" in _message(e)


def _privilege_change(e: Event) -> bool:
    return e.event_type == "privilege_change"


DEFAULT_RULES: List[Rule] = [
    Rule("R-AUTH-001", "Authentication failure", "low", _failed_login),
    Rule("R-PROC-001", "Credential dumping tool indicator", "high", _credential_dumping_tool),
    Rule("R-PROC-002", "Encoded PowerShell command", "high", _encoded_powershell),
    Rule("R-FILE-001", "Access to password hash file", "high", _shadow_file_access),
    Rule("R-PRIV-001", "Privilege change", "medium", _privilege_change),
]


def evaluate(event: Event, rules: List[Rule] = DEFAULT_RULES) -> List[Alert]:
    """Run every stateless rule against one event."""
    return [
        Alert(rule_id=r.rule_id, title=r.title, severity=r.severity, event=event.to_dict())
        for r in rules
        if r.matches(event)
    ]


class BruteForceDetector:
    """Alert when one source IP has `threshold` failed logins within `window_seconds`.

    State is kept per IP. After an alert, that IP's counter resets, so one
    attack produces one alert instead of one alert per failed login.
    This class is not thread-safe on its own; the Pipeline serializes calls.
    """

    rule_id = "R-AUTH-002"
    title = "Possible brute-force login attempts"
    severity = "high"

    def __init__(self, threshold: int = 5, window_seconds: int = 300) -> None:
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if window_seconds < 1:
            raise ValueError("window_seconds must be positive")
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._failures: Dict[str, Deque[datetime]] = {}

    def observe(self, event: Event) -> Optional[Alert]:
        if event.event_type != "auth_failure" or not event.src_ip:
            return None
        try:
            ts = datetime.fromisoformat(event.timestamp)
        except ValueError:
            return None

        window = self._failures.setdefault(event.src_ip, deque())
        window.append(ts)
        # Drop failures that fall outside the window ending at this event.
        cutoff_seconds = self.window_seconds
        while window and (ts - window[0]).total_seconds() > cutoff_seconds:
            window.popleft()

        if len(window) >= self.threshold:
            count = len(window)
            window.clear()
            alert = Alert(
                rule_id=self.rule_id,
                title=self.title,
                severity=self.severity,
                event=event.to_dict(),
            )
            alert.triage = {"failed_attempts": count, "window_seconds": self.window_seconds}
            return alert
        return None
