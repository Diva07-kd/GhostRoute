"""
GhostRoute — Defense Rule Recommendation Engine
"""

from __future__ import annotations

from typing import List, Dict, Any
from .object_registry import DetectionObjectRegistry
from .index_builder import DetectionIndexBuilder
from .models import CanonicalRule


class DetectionRecommendationEngine:
    """
    Analyzes active rules and provides defense recommendations for uncovered MITRE techniques.
    """

    def __init__(self, registry: DetectionObjectRegistry, index_builder: DetectionIndexBuilder):
        self.registry = registry
        self.index_builder = index_builder

    def recommend_rules_for_techniques(self, technique_ids: List[str]) -> Dict[str, Any]:
        """
        Given a list of technique IDs, returns matching rules and identifies coverage gaps.
        """
        matching_rules = {}
        uncovered_techniques = []

        for tid in technique_ids:
            tid_lower = tid.strip().lower()
            rule_ids = self.index_builder.technique_index.get(tid_lower, set())
            if rule_ids:
                matching_rules[tid] = [self.registry.get_by_id(rid).title for rid in rule_ids if self.registry.get_by_id(rid)]
            else:
                uncovered_techniques.append(tid)

        return {
            "matching_rules": matching_rules,
            "uncovered_techniques": uncovered_techniques,
            "coverage_gap_ratio": len(uncovered_techniques) / max(len(technique_ids), 1)
        }
