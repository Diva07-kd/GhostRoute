"""
GhostRoute — Fusion Confidence Score Engine
=============================================
Calculates weighted confidence ratings and provides explainability rationales.
"""

from __future__ import annotations

from typing import List, Set
from rule_fusion.models import ConfidenceScore
from rule_fusion.semantic_matcher import SemanticMatcher


class ConfidenceEngine:
    """
    Computes overall fusion confidence score and builds explanation rationales.
    """

    def __init__(self) -> None:
        self.matcher = SemanticMatcher()

    def calculate_score(
        self,
        techs_a: List[str], techs_b: List[str],
        events_a: List[str], events_b: List[str],
        fields_a: List[str], fields_b: List[str],
        entities_a: List[str], entities_b: List[str],
        lolbas_a: List[str], lolbas_b: List[str],
        behavior_a: str, behavior_b: str,
    ) -> ConfidenceScore:
        # Convert lists to sets
        set_techs_a, set_techs_b = set(techs_a), set(techs_b)
        set_events_a, set_events_b = set(events_a), set(events_b)
        set_fields_a, set_fields_b = set(fields_a), set(fields_b)
        set_entities_a, set_entities_b = set(entities_a), set(entities_b)
        set_lolbas_a, set_lolbas_b = set(lolbas_a), set(lolbas_b)

        # 1. Similarity metrics
        tech_sim = self.matcher.calculate_technique_similarity(set_techs_a, set_techs_b)
        telem_sim = self.matcher.calculate_telemetry_similarity(set_events_a, set_events_b, set_fields_a, set_fields_b)
        ent_sim = self.matcher.jaccard_similarity(set_entities_a, set_entities_b)
        lol_sim = self.matcher.calculate_lolbas_similarity(set_lolbas_a, set_lolbas_b)
        beh_sim = 1.0 if behavior_a == behavior_b else 0.0

        # 2. Weighted overall score calculation
        # Weights: techniques (35%), telemetry (25%), lolbas (15%), entities (15%), behavior (10%)
        overall = (
            0.35 * tech_sim +
            0.25 * telem_sim +
            0.15 * lol_sim +
            0.15 * ent_sim +
            0.10 * beh_sim
        ) * 100.0

        # 3. Explainability reasoning
        reasons = []
        if tech_sim > 0.5:
            reasons.append(f"Shared ATT&CK techniques: {', '.join(set_techs_a.intersection(set_techs_b))}")
        if lol_sim > 0.5:
            reasons.append(f"Targeted identical LOLBAS binary resources: {', '.join(set_lolbas_a.intersection(set_lolbas_b))}")
        if telem_sim > 0.5:
            reasons.append(f"Aligned on telemetry monitors (Events: {list(set_events_a.intersection(set_events_b))})")
        if ent_sim > 0.5:
            reasons.append(f"Matched threat entities: {list(set_entities_a.intersection(set_entities_b))}")

        explanation = "; ".join(reasons) if reasons else "Fused based on baseline tactical overlap."

        return ConfidenceScore(
            overall_score=round(overall, 2),
            technique_similarity=round(tech_sim * 100.0, 2),
            telemetry_similarity=round(telem_sim * 100.0, 2),
            entity_similarity=round(ent_sim * 100.0, 2),
            behavior_similarity=round(beh_sim * 100.0, 2),
            explanation=explanation,
        )
