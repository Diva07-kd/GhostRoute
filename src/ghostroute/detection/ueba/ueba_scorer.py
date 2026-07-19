"""
GhostRoute — UEBA Scorer
==========================
Computes a UEBA (User Entity Behavior Analytics) anomaly score for each event
by comparing it against the entity's learned behavioral baseline.

UEBA signals (weighted):
  1. Login hour deviation     — 3 AM login by a 9-5 employee → high score
  2. Off-peak day activity    — weekend login by a weekday user → moderate
  3. New destination entity   — entity never talked to this host before → moderate
  4. New process name         — entity never spawned this process → high
  5. High event frequency     — burst of events in short time → moderate

Final score: weighted sum of z-scores, normalized to [0.0, 1.0].

Usage:
    baseline = EntityBaseline()
    baseline.build_from_events(historical_events)

    scorer = UebaScorer(baseline)
    score = scorer.score(event)
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import structlog

from ghostroute.detection.ueba.entity_baseline import EntityBaseline

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Scoring weights (must sum to ~1.0)
# ---------------------------------------------------------------------------
_WEIGHTS = {
    "hour_deviation":   0.35,  # strongest signal for UEBA
    "off_peak_day":     0.20,
    "new_dst_entity":   0.20,
    "new_process":      0.20,
    "unknown_entity":   0.05,  # entity not in baseline at all
}


@dataclass
class UebaScore:
    """UEBA anomaly score for a single event."""

    event_id: str
    score: float                        # 0.0 = normal, 1.0 = highly anomalous
    contributing_signals: dict[str, float] = field(default_factory=dict)
    is_anomalous: bool = False
    entity_id: str = ""

    def __post_init__(self) -> None:
        # Threshold: 0.55 = flagged as anomalous UEBA behavior
        self.is_anomalous = self.score >= 0.55


class UebaScorer:
    """
    Compute UEBA scores by comparing events against EntityBaseline profiles.

    Parameters
    ----------
    baseline: EntityBaseline with pre-built profiles
    threshold: score above which an event is flagged as anomalous (default 0.55)
    """

    def __init__(self, baseline: EntityBaseline, threshold: float = 0.55) -> None:
        self.baseline = baseline
        self.threshold = threshold

    def score(self, event: "CanonicalEvent") -> UebaScore:
        """
        Compute UEBA score for a single CanonicalEvent.

        Returns a UebaScore with contributing signal breakdown.
        """
        entity_id = event.src_entity or "unknown"
        signals: dict[str, float] = {}
        profile = self.baseline.get(entity_id)

        if profile is None or profile.total_events < 5:
            # Not enough history — give a mild unknown-entity signal
            signals["unknown_entity"] = 1.0
            raw_score = _WEIGHTS["unknown_entity"]
            return UebaScore(
                event_id=event.event_id,
                score=min(raw_score, 1.0),
                contributing_signals=signals,
                entity_id=entity_id,
            )

        # ----------------------------------------------------------------
        # Signal 1: Login hour deviation
        # ----------------------------------------------------------------
        ts = event.timestamp
        z = profile.hour_z_score(ts.hour)
        # Cap at z=3 → normalized to [0, 1]
        hour_signal = min(z / 3.0, 1.0)
        signals["hour_deviation"] = hour_signal

        # ----------------------------------------------------------------
        # Signal 2: Off-peak day
        # ----------------------------------------------------------------
        typical_days = profile.typical_days
        if ts.weekday() not in typical_days and typical_days:
            signals["off_peak_day"] = 1.0
        else:
            signals["off_peak_day"] = 0.0

        # ----------------------------------------------------------------
        # Signal 3: New destination entity
        # ----------------------------------------------------------------
        if profile.is_new_dst(event.dst_entity):
            signals["new_dst_entity"] = 1.0
        else:
            signals["new_dst_entity"] = 0.0

        # ----------------------------------------------------------------
        # Signal 4: New process name
        # ----------------------------------------------------------------
        if profile.is_new_process(event.process_name):
            signals["new_process"] = 1.0
        else:
            signals["new_process"] = 0.0

        # ----------------------------------------------------------------
        # Weighted aggregation
        # ----------------------------------------------------------------
        raw_score = sum(
            _WEIGHTS.get(k, 0.0) * v for k, v in signals.items()
        )
        final_score = min(raw_score, 1.0)

        return UebaScore(
            event_id=event.event_id,
            score=final_score,
            contributing_signals=signals,
            entity_id=entity_id,
        )

    def score_batch(self, events: list["CanonicalEvent"]) -> list[UebaScore]:
        """Score a list of events. Returns one UebaScore per event."""
        return [self.score(event) for event in events]
