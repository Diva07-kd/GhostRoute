"""
GhostRoute — Temporal Correlator
================================
Matches events based on temporal windows and chronologically adjacent sequences.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class TemporalCorrelator:
    """
    Evaluates temporal proximity and chronological sequence constraints.
    """

    @staticmethod
    def are_within_window(
        event_a: CanonicalEvent,
        event_b: CanonicalEvent,
        max_gap_seconds: float = 300.0,
    ) -> bool:
        """
        Check if the gap between event_a and event_b is within the temporal threshold.
        """
        gap = abs((event_b.timestamp - event_a.timestamp).total_seconds())
        return gap <= max_gap_seconds
