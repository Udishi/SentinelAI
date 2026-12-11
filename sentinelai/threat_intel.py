"""Threat-intelligence enrichment.

Enrichment adds context to an event: "this source IP is listed as a known
scanner, with 80% confidence, by feed X". Analysts and rules can then use that
context.

Design choices:
* Indicators come from a LOCAL JSON feed file. There are no network calls, no
  API keys and no external services, so the project runs offline and its
  results are reproducible.
* Each indicator is validated on load. A malformed entry raises an error
  instead of being silently ignored, because a broken feed should be noticed.
* Enrichment never removes or changes the original fields. It only adds a
  "threat_intel" list under event.raw.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, replace
from typing import Any, Dict, List, Optional

from .models import Event

INDICATOR_TYPES = ("ip", "user")


@dataclass(frozen=True)
class Indicator:
    value: str
    kind: str        # "ip" or "user"
    category: str    # e.g. "scanner", "botnet", "compromised_account"
    confidence: int  # 0-100
    source: str      # name of the feed the indicator came from


def _normalize_value(kind: str, value: str) -> str:
    if kind == "ip":
        return str(ipaddress.ip_address(value.strip()))
    return value.strip().lower()


def parse_indicator(data: Dict[str, Any]) -> Indicator:
    """Validate one feed entry. Raises ValueError with a clear message if invalid."""
    if not isinstance(data, dict):
        raise ValueError("indicator must be an object")
    kind = data.get("type")
    if kind not in INDICATOR_TYPES:
        raise ValueError(f"indicator type must be one of {INDICATOR_TYPES}")
    raw_value = data.get("value")
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError("indicator 'value' is required")
    try:
        value = _normalize_value(kind, raw_value)
    except ValueError as exc:
        raise ValueError(f"invalid {kind} indicator {raw_value!r}") from exc
    confidence = data.get("confidence")
    if not isinstance(confidence, int) or isinstance(confidence, bool) or not 0 <= confidence <= 100:
        raise ValueError("indicator 'confidence' must be an integer from 0 to 100")
    category = data.get("category", "unknown")
    source = data.get("source", "local")
    if not isinstance(category, str) or not isinstance(source, str):
        raise ValueError("indicator 'category' and 'source' must be strings")
    return Indicator(
        value=value,
        kind=kind,
        category=category[:64],
        confidence=confidence,
        source=source[:64],
    )


class ThreatIntel:
    """An in-memory lookup table of indicators."""

    def __init__(self, indicators: Optional[List[Indicator]] = None) -> None:
        self._index: Dict[tuple, Indicator] = {}
        for ind in indicators or []:
            self._index[(ind.kind, ind.value)] = ind

    def __len__(self) -> int:
        return len(self._index)

    def lookup(self, kind: str, value: Optional[str]) -> Optional[Indicator]:
        if not value:
            return None
        return self._index.get((kind, value))

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ThreatIntel":
        if not isinstance(data, dict) or not isinstance(data.get("indicators"), list):
            raise ValueError("feed must be an object with an 'indicators' list")
        return cls([parse_indicator(entry) for entry in data["indicators"]])

    @classmethod
    def from_file(cls, path: str) -> "ThreatIntel":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))


class Enricher:
    def __init__(self, intel: ThreatIntel) -> None:
        self.intel = intel

    def enrich(self, event: Event) -> Event:
        """Return a copy of the event with matching threat-intel context attached."""
        # Only the feed may set this field; drop anything the sender supplied.
        if "threat_intel" in event.raw:
            event = replace(event, raw={k: v for k, v in event.raw.items() if k != "threat_intel"})
        matches = []
        ip_hit = self.intel.lookup("ip", event.src_ip)
        if ip_hit:
            matches.append(ip_hit)
        user_hit = self.intel.lookup("user", event.user)
        if user_hit:
            matches.append(user_hit)
        if not matches:
            return event
        context = [
            {
                "type": m.kind,
                "value": m.value,
                "category": m.category,
                "confidence": m.confidence,
                "source": m.source,
            }
            for m in matches
        ]
        new_raw = {**event.raw, "threat_intel": context}
        return replace(event, raw=new_raw)
