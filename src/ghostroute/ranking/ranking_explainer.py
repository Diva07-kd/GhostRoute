"""
GhostRoute — Ranking Explainer
==============================
Generates comparative, human-readable explanations of why one route was prioritized over another.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from ghostroute.ranking.critical_asset import is_critical_entity

if TYPE_CHECKING:
    from ghostroute.reconstruction.schema import AttackPath


class RankingExplainer:
    """
    Explains the prioritization and comparison of attack paths.
    """

    @staticmethod
    def explain_priority(path_a: AttackPath, path_b: AttackPath) -> str:
        """
        Explains why Path A was ranked above Path B.
        """
        reasons = []

        # 1. Compare critical asset traversal
        nodes_a = {h.src_entity for h in path_a.hops} | {h.dst_entity for h in path_a.hops if h.dst_entity}
        nodes_b = {h.src_entity for h in path_b.hops} | {h.dst_entity for h in path_b.hops if h.dst_entity}

        crit_a = [n for n in nodes_a if is_critical_entity(n)]
        crit_b = [n for n in nodes_b if is_critical_entity(n)]

        if crit_a and not crit_b:
            reasons.append(f"Traverses critical enterprise asset(s) ({', '.join(crit_a)}) while Path B does not")
        elif len(crit_a) > len(crit_b):
            reasons.append(f"Traverses more critical assets ({len(crit_a)}) than Path B ({len(crit_b)})")

        # 2. Compare rule matches count
        rules_a = sum(len(h.rule_match_ids) for h in path_a.hops)
        rules_b = sum(len(h.rule_match_ids) for h in path_b.hops)
        if rules_a > rules_b:
            reasons.append(f"Contains more signature rule confirmations ({rules_a}) than Path B ({rules_b})")

        # 3. Compare path length (lateral movement depth)
        if len(path_a.hops) > len(path_b.hops):
            reasons.append(f"Shows deeper lateral movement path length ({len(path_a.hops)} hops vs. {len(path_b.hops)} hops)")

        # 4. Compare confidence score
        if path_a.path_score > path_b.path_score + 0.10:
            reasons.append(f"Significantly higher PECM path confidence ({path_a.path_score*100:.1f}% vs. {path_b.path_score*100:.1f}%)")

        if not reasons:
            reasons.append("Marginally higher overall composite prioritization index score")

        return f"Ranked above due to: {'; '.join(reasons)}."
