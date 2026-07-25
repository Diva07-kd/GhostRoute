"""
GhostRoute — Confidence Aggregator
==================================
Computes timeline confidence, identity confidence, and overall Security Session confidence.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class ConfidenceAggregator:
    """
    Computes correlation confidence metrics for grouped events.
    """

    @staticmethod
    def compute_session_confidence(
        events: list[CanonicalEvent],
        has_identity_match: bool,
        has_network_match: bool,
        has_host_match: bool,
    ) -> float:
        """
        Scoring methodology:
        - Start with a baseline confidence of 0.5.
        - Add 0.2 if there is an identity match (user/logon).
        - Add 0.15 if there is a network match (IP/port).
        - Add 0.15 if there is a host/process match.
        - Cap between 0.0 and 1.0.
        """
        score = 0.5
        if has_identity_match:
            score += 0.2
        if has_network_match:
            score += 0.15
        if has_host_match:
            score += 0.15
        return min(max(score, 0.0), 1.0)
