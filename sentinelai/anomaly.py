"""Statistical anomaly detection.

This module learns what "normal" looks like from a baseline of events, then
flags new events that differ strongly from that baseline.

Method: robust z-scores. For each numeric feature we store the median and the
median absolute deviation (MAD) of the baseline. The MAD is used instead of the
mean and standard deviation because a few extreme values in the baseline
(an attacker's activity, a data glitch) barely move the median, but they would
distort the mean. A new value's score is how many "robust standard deviations"
it sits from the median. The event's anomaly score is its largest feature score.

This is classical statistics, not deep learning. It is simple, explainable and
deterministic, which suits a portfolio project. The same interface could later
wrap a scikit-learn model (for example, IsolationForest) without changing the
pipeline.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .models import Alert, Event

# 1.4826 converts MAD into a standard-deviation-like scale for normal data.
_MAD_TO_SIGMA = 1.4826


def _hour_of_day(event: Event) -> float:
    return float(datetime.fromisoformat(event.timestamp).hour)


def _message_length(event: Event) -> float:
    return float(len(event.message))


# Feature name -> function that extracts a number from an event.
FEATURES: Dict[str, Callable[[Event], float]] = {
    "hour_of_day": _hour_of_day,
    "message_length": _message_length,
}


@dataclass(frozen=True)
class FeatureBaseline:
    median: float
    scale: float  # robust standard deviation; never zero (see fit)


class AnomalyDetector:
    """Flags events whose features are far from a learned baseline.

    Usage:
        detector = AnomalyDetector(threshold=3.5)
        detector.fit(normal_events)      # must be called before observe()
        alert = detector.observe(event)  # Alert or None
    """

    rule_id = "R-ML-001"
    title = "Statistical anomaly in event behaviour"
    severity = "medium"

    def __init__(self, threshold: float = 3.5, min_baseline: int = 10) -> None:
        if threshold <= 0:
            raise ValueError("threshold must be positive")
        if min_baseline < 2:
            raise ValueError("min_baseline must be at least 2")
        self.threshold = threshold
        self.min_baseline = min_baseline
        self._baseline: Optional[Dict[str, FeatureBaseline]] = None

    @property
    def is_fitted(self) -> bool:
        return self._baseline is not None

    def fit(self, events: Iterable[Event]) -> "AnomalyDetector":
        events = list(events)
        if len(events) < self.min_baseline:
            raise ValueError(
                f"need at least {self.min_baseline} baseline events, got {len(events)}"
            )
        baseline: Dict[str, FeatureBaseline] = {}
        for name, extract in FEATURES.items():
            values = [extract(e) for e in events]
            median = statistics.median(values)
            mad = statistics.median(abs(v - median) for v in values)
            scale = mad * _MAD_TO_SIGMA
            # A zero scale would divide by zero. Falling back to 1.0 means the
            # score becomes the raw distance from the median, which is still
            # a sensible, documented behaviour for constant features.
            baseline[name] = FeatureBaseline(median=median, scale=scale or 1.0)
        self._baseline = baseline
        return self

    def score(self, event: Event) -> Tuple[float, Dict[str, float]]:
        """Return (overall score, per-feature scores). Requires fit()."""
        if self._baseline is None:
            raise RuntimeError("AnomalyDetector must be fitted before scoring")
        per_feature: Dict[str, float] = {}
        for name, extract in FEATURES.items():
            base = self._baseline[name]
            per_feature[name] = abs(extract(event) - base.median) / base.scale
        return max(per_feature.values()), per_feature

    def observe(self, event: Event) -> Optional[Alert]:
        if self._baseline is None:
            return None  # not trained yet, so nothing can be flagged
        try:
            overall, per_feature = self.score(event)
        except ValueError:
            return None  # unparseable timestamp: skip rather than guess
        if overall < self.threshold:
            return None
        alert = Alert(
            rule_id=self.rule_id,
            title=self.title,
            severity=self.severity,
            event=event.to_dict(),
        )
        alert.triage = {
            "anomaly_score": round(overall, 2),
            "feature_scores": {k: round(v, 2) for k, v in per_feature.items()},
            "threshold": self.threshold,
            "model": "robust-zscore-v1",
        }
        return alert
