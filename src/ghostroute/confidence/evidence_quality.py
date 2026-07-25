"""
GhostRoute — Evidence Quality Metrics
=====================================
Computes metadata metrics for evaluating the quality, consistency, and completeness of telemetry evidence.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.confidence.evidence_model import EvidenceItem


class EvidenceQualityEvaluator:
    """
    Evaluates quality indicators across a collection of EvidenceItems.
    """

    @staticmethod
    def calculate_completeness(items: list[EvidenceItem], expected_types: list[str]) -> float:
        """
        Telemetry Completeness: Fraction of expected log categories observed.
        """
        if not expected_types:
            return 1.0
        observed_types = {item.evidence_type for item in items}
        matched = observed_types & set(expected_types)
        return len(matched) / len(expected_types)

    @staticmethod
    def calculate_freshness(items: list[EvidenceItem], current_time: datetime) -> float:
        """
        Evidence Freshness: Time decay multiplier (more recent evidence is more trusted).
        """
        if not items:
            return 1.0
        newest = max(item.timestamp for item in items)
        age_seconds = abs((current_time - newest).total_seconds())
        # Decay over 24 hours (86400s)
        import math
        return float(math.exp(-age_seconds / 86400.0))

    @staticmethod
    def calculate_consistency(items: list[EvidenceItem]) -> float:
        """
        Evidence Consistency: Ratio of confirmational evidence versus conflicting evidence.
        """
        if not items:
            return 1.0
        conflicting = sum(1 for item in items if item.confidence < 0.3)
        return 1.0 - (conflicting / len(items))

    @staticmethod
    def calculate_cross_source_confirmation(items: list[EvidenceItem]) -> float:
        """
        Cross-source Confirmation: Multiplier for multiple telemetry sources corroborating the path.
        """
        if not items:
            return 0.0
        sources = {item.evidence_source.lower() for item in items}
        # Multi-source boost: 0.5 for 1 source, 0.85 for 2 sources, 1.0 for 3+ sources
        if len(sources) >= 3:
            return 1.0
        if len(sources) == 2:
            return 0.85
        return 0.5

    @staticmethod
    def calculate_missing_penalty(items: list[EvidenceItem], expected_sources: list[str]) -> float:
        """
        Missing Telemetry Penalty: Multiplier penalty when critical sources (e.g. Sysmon, Firewall) are missing.
        """
        if not expected_sources:
            return 1.0
        observed_sources = {item.evidence_source.lower() for item in items}
        missing_count = sum(1 for src in expected_sources if src.lower() not in observed_sources)
        # Apply 0.15 penalty per missing source
        penalty = 1.0 - (0.15 * missing_count)
        return max(penalty, 0.20)
