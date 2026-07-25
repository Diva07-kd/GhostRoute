"""
GhostRoute — Semantic Matcher Engine
======================================
Computes similarity ratios on normalized structural properties of rules:
ATT&CK technique tags, Event IDs, OSSEM fields, entities, and LOLBAS binaries.
"""

from __future__ import annotations

from typing import Any, Set


class SemanticMatcher:
    """
    Computes structural similarity scores between rules without text comparison.
    """

    def jaccard_similarity(self, set_a: Set[Any], set_b: Set[Any]) -> float:
        """Calculate Jaccard similarity coefficient (0.0 to 1.0)."""
        if not set_a or not set_b:
            return 0.0
        union = set_a.union(set_b)
        intersection = set_a.intersection(set_b)
        return float(len(intersection)) / len(union)

    def calculate_technique_similarity(self, techs_a: Set[str], techs_b: Set[str]) -> float:
        return self.jaccard_similarity(techs_a, techs_b)

    def calculate_telemetry_similarity(
        self,
        events_a: Set[str], events_b: Set[str],
        fields_a: Set[str], fields_b: Set[str]
    ) -> float:
        evt_sim = self.jaccard_similarity(events_a, events_b)
        field_sim = self.jaccard_similarity(fields_a, fields_b)

        if not events_a and not events_b:
            return field_sim
        if not fields_a and not fields_b:
            return evt_sim

        return 0.5 * evt_sim + 0.5 * field_sim

    def calculate_lolbas_similarity(self, lolbas_a: Set[str], lolbas_b: Set[str]) -> float:
        return self.jaccard_similarity(lolbas_a, lolbas_b)
