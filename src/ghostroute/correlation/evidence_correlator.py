"""
GhostRoute — Evidence Correlator
================================
Aggregates alert matches (Sigma rule IDs) and computes combined risk indicators.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class EvidenceCorrelator:
    """
    Evaluates evidence rule matches and risk indicators.
    """

    @staticmethod
    def aggregate_evidence(events: list[CanonicalEvent]) -> list[str]:
        rules = []
        for e in events:
            matches = e.extra.get("rule_match_ids")
            if matches:
                rules.extend(matches)
        return list(set(rules))

    @staticmethod
    def calculate_risk(events: list[CanonicalEvent]) -> float:
        anomaly_scores = [
            e.extra.get("anomaly_score") for e in events 
            if e.extra.get("anomaly_score") is not None
        ]
        return max(anomaly_scores) if anomaly_scores else 0.0
