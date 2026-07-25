"""
GhostRoute — Telemetry Correlation Confidence Engine
=======================================================
Computes strength and correlation weights for telemetry alerts and timeline chains.
"""

from __future__ import annotations

from typing import List
from telemetry.models import CanonicalTelemetry, TelemetryEvidence


class CorrelationConfidenceEngine:
    """
    Computes correlation trust boundaries and evidence strengths.
    """

    def calculate_correlation_confidence(self, events: List[CanonicalTelemetry]) -> float:
        """Compute trust confidence based on telemetry density and shared techniques."""
        if not events:
            return 0.0

        base_score = 50.0
        # If we chain multiple events, increase confidence
        if len(events) > 1:
            base_score += min(len(events) * 5.0, 20.0)

        # If events share ATT&CK techniques, boost confidence
        shared_techs = set()
        for ev in events:
            if ev.mapped_techniques:
                shared_techs.update(ev.mapped_techniques)
        
        if shared_techs:
            base_score += min(len(shared_techs) * 5.0, 15.0)

        # If a verified canonical detection is associated, boost to high confidence
        if any(ev.mapped_canonical_detection for ev in events):
            base_score += 15.0

        return min(base_score, 100.0)

    def calculate_evidence_strength(self, evidence: TelemetryEvidence) -> float:
        """Rate evidence strength based on completeness of resolved entities."""
        base_strength = 40.0

        # Entity density check
        entity_count = len(evidence.entities)
        base_strength += min(entity_count * 10.0, 30.0)

        # Attack tags check
        if evidence.techniques:
            base_strength += 15.0

        if evidence.canonical_detection_id:
            base_strength += 15.0

        return min(base_strength, 100.0)
