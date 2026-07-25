"""
GhostRoute — Fusion Conflict Resolution Engine
================================================
Resolves conflicting metadata severities, confidence values, and telemetry targets.
"""

from __future__ import annotations

from typing import List


class ConflictResolver:
    """
    Standardizes conflicting metadata definitions into a single, cohesive profile.
    """

    SEVERITY_WEIGHTS = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "informational": 0,
    }

    def resolve_severity(self, severities: List[str]) -> str:
        """Choose the highest severity rating among fused rules."""
        if not severities:
            return "medium"

        highest_weight = -1
        resolved_sev = "medium"

        for sev in severities:
            clean_sev = sev.lower().strip()
            weight = self.SEVERITY_WEIGHTS.get(clean_sev, 2)
            if weight > highest_weight:
                highest_weight = weight
                resolved_sev = clean_sev

        return resolved_sev

    def merge_lists(self, list_a: List[str], list_b: List[str]) -> List[str]:
        """Deduplicate and sort merged string arrays."""
        return sorted(list(set(list_a).union(set(list_b))))
