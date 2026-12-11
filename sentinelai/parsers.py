"""Log parsers. Each parser turns one raw text line into an event dict that
Event.from_dict() can validate. Parsers are plain functions so new formats
can be added without touching the rest of the pipeline."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from typing import Callable, Dict, Optional

Parser = Callable[[str], Optional[Dict]]

# Example: "Jan  5 10:22:01 host sshd[1234]: Failed password for alice from 10.0.0.5 port 22 ssh2"
_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\S+|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+"
    r"(?P<msg>.*)$"
)
_FAILED_SSH_RE = re.compile(r"^Failed password for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+)(?: port \d+)?(?: ssh2)?$")


def parse_json_line(line: str) -> Optional[Dict]:
    """Parse a line that already holds a JSON object."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _timestamp(text: str) -> str:
    if text[0].isdigit():
        return text
    now = datetime.now()
    when = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
    if when > now + timedelta(days=1):  # December lines read in January
        when = when.replace(year=now.year - 1)
    return when.astimezone().isoformat()


def parse_syslog_line(line: str) -> Optional[Dict]:
    """Parse a classic BSD-style syslog line and extract simple SSH failures."""
    m = _SYSLOG_RE.match(line.strip())
    if not m:
        return None
    msg = m.group("msg")
    try:
        timestamp = _timestamp(m.group("ts"))
    except ValueError:
        return None
    event: Dict = {
        "source": f"syslog:{m.group('host')}:{m.group('proc')}",
        "event_type": "syslog",
        "timestamp": timestamp,
        "message": msg,
        "raw": {"line": line.strip()},
    }
    failed = _FAILED_SSH_RE.match(msg) if m.group("proc").startswith("sshd") else None
    if failed:
        event["event_type"] = "auth_failure"
        event["user"] = failed.group("user")
        event["src_ip"] = failed.group("ip")
    return event


PARSERS: Dict[str, Parser] = {
    "json": parse_json_line,
    "syslog": parse_syslog_line,
}


def parse_line(line: str, fmt: str) -> Optional[Dict]:
    if fmt not in PARSERS:
        raise ValueError(f"unknown log format: {fmt}")
    return PARSERS[fmt](line)
