"""Normalization: turn validated events into a consistent shape before detection.

Rules rely on fields like event_type and src_ip, so they must look the same
no matter which log source produced the event. This module:
  * maps vendor-specific event names to a shared vocabulary,
  * converts timestamps to UTC ISO-8601,
  * validates IP addresses (invalid ones are dropped, not trusted),
  * lowercases usernames and trims whitespace.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Optional

from .models import Event

# Vendor or source-specific names -> shared event types.
EVENT_TYPE_ALIASES = {
    "logon_failed": "auth_failure",
    "failed_login": "auth_failure",
    "login_failed": "auth_failure",
    "authentication_failure": "auth_failure",
    "logon_success": "auth_success",
    "login_ok": "auth_success",
    "process_created": "process",
    "process_start": "process",
}


def normalize_event_type(value: str) -> str:
    key = value.strip().lower().replace(" ", "_").replace("-", "_")
    return EVENT_TYPE_ALIASES.get(key, key)


def normalize_timestamp(value: str) -> str:
    """Return a UTC ISO-8601 string. Naive times are assumed to be UTC.
    Unparseable values fall back to an error so bad data is visible."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"unparseable timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def normalize_ip(value: Optional[str]) -> Optional[str]:
    """Return a canonical IP string, or None if the value is not a valid IP."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def normalize_event(event: Event) -> Event:
    """Return a new, normalized copy of the event."""
    return Event(
        source=event.source.strip().lower(),
        event_type=normalize_event_type(event.event_type),
        timestamp=normalize_timestamp(event.timestamp),
        user=event.user.strip().lower() if event.user else None,
        src_ip=normalize_ip(event.src_ip),
        message=event.message.strip(),
        raw=event.raw,
    )
