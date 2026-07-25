"""
GhostRoute — Recommendation Engine
=====================================
Orchestrates and merges containment and remediation plans into a consolidated report interface.
"""

from __future__ import annotations

from typing import List, Dict, Tuple
from incident_builder.models import ContainmentRecommendation, RemediationRecommendation
from incident_builder.containment_engine import ContainmentEngine
from incident_builder.remediation_engine import RemediationEngine
from attack_graph.models import AttackGraph


class RecommendationEngine:
    """
    Coordinates action recommendations from containment and remediation plugins.
    """

    def __init__(self) -> None:
        self.containment_engine = ContainmentEngine()
        self.remediation_engine = RemediationEngine()

    def generate_recommendations(
        self,
        graph: AttackGraph
    ) -> Tuple[List[ContainmentRecommendation], List[RemediationRecommendation]]:
        """Orchestrate containment and remediation recommendations based on the graph topology."""
        containment = self.containment_engine.generate_containment_plan(graph)
        remediation = self.remediation_engine.generate_remediation_plan(graph)

        # Deduplicate recommendations by type and target
        deduped_containment = []
        seen_cont = set()
        for c in containment:
            key = (c.action_type, c.target)
            if key not in seen_cont:
                seen_cont.add(key)
                deduped_containment.append(c)

        deduped_remediation = []
        seen_rem = set()
        for r in remediation:
            key = (r.action_type, r.target)
            if key not in seen_rem:
                seen_rem.add(key)
                deduped_remediation.append(r)

        return deduped_containment, deduped_remediation
