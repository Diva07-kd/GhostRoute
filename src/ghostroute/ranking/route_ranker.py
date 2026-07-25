"""
GhostRoute — Attack Path Ranking & Prioritization Engine (APRPE)
==================================================================
The central orchestrator that suppresses, deduplicates, clusters, and prioritizes
reconstructed attack paths.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from ghostroute.ranking.suppression_engine import PathSuppressionEngine
from ghostroute.ranking.path_deduplicator import PathDeduplicator
from ghostroute.ranking.path_score import AttackPathScorer
from ghostroute.ranking.top_n_selector import TopNSelector
from ghostroute.ranking.business_impact import BusinessImpactModel
from ghostroute.ranking.ranking_explainer import RankingExplainer

if TYPE_CHECKING:
    from ghostroute.reconstruction.schema import AttackPath


class AttackPathRanker:
    """
    APRPE engine orchestrator.
    """

    @staticmethod
    def rank_and_prioritize(
        paths: list[AttackPath],
        limit: int = 5,
        missing_sysmon: bool = False,
        missing_firewall: bool = False,
    ) -> list[AttackPath]:
        if not paths:
            return []

        # 1. Suppression
        filtered = PathSuppressionEngine.filter_paths(paths)
        if not filtered:
            # Fallback to avoid complete empty output if all are suppressed
            filtered = paths

        # 2. Deduplication
        deduped = PathDeduplicator.deduplicate(filtered)

        # 3. Path Scoring (re-calculate prioritisation scores)
        scored_pairs = []
        for p in deduped:
            p_score = AttackPathScorer.compute_prioritization_score(
                p,
                missing_sysmon=missing_sysmon,
                missing_firewall=missing_firewall,
            )
            # Temporarily update path_score to represent the prioritization index
            p.path_score = p_score
            scored_pairs.append(p)

        # Sort descending by prioritization score
        scored_pairs.sort(key=lambda item: item.path_score, reverse=True)

        # 4. Top-N Selection (maximize coverage, reduce redundancy)
        top_n = TopNSelector.select_top_n(scored_pairs, n=limit)

        # 5. Annotation (business impact, rank, reasons)
        for idx, p in enumerate(top_n):
            rank = idx + 1
            
            # Determine indicators
            entities = []
            for h in p.hops:
                entities.append(h.src_entity)
                if h.dst_entity:
                    entities.append(h.dst_entity)

            has_cred = any("cred" in str(h.rule_match_ids).lower() for h in p.hops)
            has_priv = any("priv" in str(h.rule_match_ids).lower() or "bypass" in str(h.rule_match_ids).lower() for h in p.hops)
            has_exfil = any("exfil" in str(h.rule_match_ids).lower() or "ftp" in str(h.rule_match_ids).lower() for h in p.hops)

            impact = BusinessImpactModel.estimate_impact(
                entities=entities,
                has_credential_theft=has_cred,
                has_privilege_escalation=has_priv,
                has_exfiltration=has_exfil,
                lateral_hops=len(p.hops),
            )

            # Assign properties (dynamic attribute binding to prevent schema breakages)
            p.route_rank = rank
            p.business_impact = impact
            
            if rank < len(top_n):
                reason = RankingExplainer.explain_priority(p, top_n[rank])
            else:
                reason = "Highest remaining prioritized candidate based on evidence quality and completeness."
            
            p.reason_for_ranking = reason

        return top_n
