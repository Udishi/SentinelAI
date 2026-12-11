"""Ingest events -> normalize -> enrich -> detect -> triage -> store."""

from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional, Sequence

from .anomaly import AnomalyDetector
from .incidents import IncidentManager
from .insights import failure_ids
from .mitre import technique_for
from .models import Alert, Event
from .normalize import normalize_event
from .parsers import parse_line
from .risk import RiskScorer
from .rules import BruteForceDetector, evaluate
from .storage import Storage
from .threat_intel import Enricher
from .triage import HeuristicTriager, Triager

# Any object with observe(event) -> Optional[Alert] can be a detector.
Detector = Any  # BruteForceDetector | AnomalyDetector | custom


class Pipeline:
    def __init__(
        self,
        storage: Storage,
        triager: Optional[Triager] = None,
        detectors: Optional[Sequence[Detector]] = None,
        enricher: Optional[Enricher] = None,
        incidents: Optional[IncidentManager] = None,
    ) -> None:
        self.storage = storage
        self.triager: Triager = triager or HeuristicTriager()
        # Fresh default per pipeline so detector state is never shared.
        self.detectors: List[Detector] = (
            list(detectors) if detectors is not None else [BruteForceDetector()]
        )
        self.enricher = enricher
        self.risk_scorer = RiskScorer()
        self.incidents = incidents
        # Stateful detectors are not thread-safe, so calls are serialized here.
        self._detect_lock = threading.Lock()

    def ingest(self, data: Dict[str, Any]) -> List[Alert]:
        event = normalize_event(Event.from_dict(data))
        if self.enricher is not None:
            event = self.enricher.enrich(event)
        event_id = self.storage.save_event(event.to_dict())
        candidates = evaluate(event)
        with self._detect_lock:
            for detector in self.detectors:
                alert = detector.observe(event)
                if alert is not None:
                    candidates.append(alert)
        stored: List[Alert] = []
        for alert in candidates:
            alert.triage = {**alert.triage, **self.triager.triage(alert)}
            alert.triage.update(self.risk_scorer.score(alert))
            technique = technique_for(alert.rule_id)
            if technique:
                alert.triage["mitre"] = technique
            alert.triage["evidence_event_ids"] = (
                failure_ids(self.storage, event.src_ip, event_id, event.timestamp,
                            next(d.window_seconds for d in self.detectors if getattr(d, "rule_id", "") == "R-AUTH-002"))
                if alert.rule_id == "R-AUTH-002" else [event_id])
            saved = self.storage.save_alert(alert)
            stored.append(saved)
            if self.incidents is not None:
                self.incidents.attach(saved)
        return stored

    def ingest_file(self, path: str, fmt: str) -> Dict[str, int]:
        """Read a log file line by line. Bad lines are counted and skipped,
        so one malformed line never stops the whole file."""
        counts = {"lines": 0, "parsed": 0, "skipped": 0, "alerts": 0}
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                counts["lines"] += 1
                data = parse_line(line, fmt)
                if data is None:
                    counts["skipped"] += 1
                    continue
                try:
                    alerts = self.ingest(data)
                except ValueError:
                    counts["skipped"] += 1
                    continue
                counts["parsed"] += 1
                counts["alerts"] += len(alerts)
        return counts
