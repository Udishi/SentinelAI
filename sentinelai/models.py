"""Core data models for events and alerts."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, Optional

SEVERITIES = ("low", "medium", "high", "critical")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Event:
    """A normalized security event."""

    source: str
    event_type: str
    timestamp: str = field(default_factory=utc_now)
    user: Optional[str] = None
    src_ip: Optional[str] = None
    message: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Event":
        """Validate and normalize an untrusted dict into an Event."""
        if not isinstance(data, dict):
            raise ValueError("event must be an object")
        source = data.get("source")
        event_type = data.get("event_type")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("'source' is required")
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("'event_type' is required")
        message = data.get("message", "")
        if not isinstance(message, str):
            raise ValueError("'message' must be a string")
        if len(message) > 4096:
            message = message[:4096]
        return Event(
            source=source.strip()[:128],
            event_type=event_type.strip()[:128],
            timestamp=str(data.get("timestamp") or utc_now())[:64],
            user=_opt_str(data.get("user"), 256),
            src_ip=_opt_str(data.get("src_ip"), 64),
            message=message,
            raw=data.get("raw") if isinstance(data.get("raw"), dict) else {},
        )


def _opt_str(value: Any, limit: int) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("expected a string field")
    return value[:limit]


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    event: Dict[str, Any]
    triage: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now)
    id: Optional[int] = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity: {self.severity}")
