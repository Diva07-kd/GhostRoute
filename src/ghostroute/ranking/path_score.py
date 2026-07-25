"""
GhostRoute — Path Scoring Model
===============================
Calculates the final prioritzation score for attack routes using multi-factor evidence fusion.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from ghostroute.ranking.critical_asset import get_criticality_boost

if TYPE_CHECKING:
    from ghostroute.reconstruction.schema import AttackPath


class AttackPathScorer:
    """
    Computes final prioritization score:
    Score = Confidence * EvidenceQuality * Criticality * Completeness * CampaignProbability - Penalties
    """

    @staticmethod
    def compute_prioritization_score(
        path: AttackPath,
        missing_sysmon: bool = False,
        missing_firewall: bool = False,
    ) -> float:
        # 1. PECM confidence
        confidence = float(path.path_score)

        # Extract entities and rules from path hops
        entities = []
        rules = set()
        ccm_probabilities = []
        has_loop = False
        seen_nodes = set()

        for h in path.hops:
            entities.append(h.src_entity)
            if h.dst_entity:
                entities.append(h.dst_entity)
            for rule in h.rule_match_ids:
                rules.add(rule)
            if h.campaign_link_probability is not None:
                ccm_probabilities.append(h.campaign_link_probability)

            # Check loops
            if h.src_entity in seen_nodes or (h.dst_entity and h.dst_entity in seen_nodes):
                has_loop = True
            seen_nodes.add(h.src_entity)
            if h.dst_entity:
                seen_nodes.add(h.dst_entity)

        entities = list(set(entities))

        # 2. Evidence Quality (0.5 to 1.0 based on unique rules)
        evidence_quality = min(0.5 + (len(rules) * 0.1), 1.0)

        # 3. Criticality boost (1.0 to 1.5)
        criticality = get_criticality_boost(entities)

        # 4. Completeness (reward longer chains, e.g. min(1.0, len(hops) / 3))
        completeness = min(1.0, max(0.5, len(path.hops) / 3.0))

        # 5. Campaign Probability
        campaign_prob = sum(ccm_probabilities) / len(ccm_probabilities) if ccm_probabilities else 0.50

        # Calculate base score
        base_score = confidence * evidence_quality * criticality * completeness * campaign_prob

        # Calculate penalties
        penalties = 0.0
        if has_loop:
            penalties += 0.15
        if missing_sysmon:
            penalties += 0.10
        if missing_firewall:
            penalties += 0.10

        final_score = base_score - penalties
        return float(max(0.0, min(1.0, final_score)))
