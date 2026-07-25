"""
GhostRoute — Top-N Selection
============================
Filters and selects the Top-N attack routes maximizing entity/event coverage and reducing redundancy.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from ghostroute.ranking.path_deduplicator import PathDeduplicator

if TYPE_CHECKING:
    from ghostroute.reconstruction.schema import AttackPath


class TopNSelector:
    """
    Selects the Top-N routes that maximize overall coverage of compromised assets.
    """

    @staticmethod
    def select_top_n(paths: list[AttackPath], n: int = 5, coverage_weight: float = 0.30) -> list[AttackPath]:
        """
        Greedily selects Top-N paths.
        For each step, scores candidate paths using a mixture of:
          - Path score (70%)
          - Path's novelty (coverage of nodes not yet covered by already selected paths) (30%)
        """
        if not paths:
            return []

        selected: list[AttackPath] = []
        candidates = list(paths)
        covered_nodes: set[str] = set()

        while len(selected) < n and candidates:
            best_idx = -1
            best_score = -999.0

            for idx, cand in enumerate(candidates):
                cand_nodes = PathDeduplicator.get_path_nodes(cand)
                novel_nodes = cand_nodes - covered_nodes
                
                # Novelty score: ratio of novel nodes to candidate nodes
                novelty = len(novel_nodes) / len(cand_nodes) if cand_nodes else 0.0

                # Composite selection score
                score = (1.0 - coverage_weight) * cand.path_score + coverage_weight * novelty

                if score > best_score:
                    best_score = score
                    best_idx = idx

            if best_idx != -1:
                chosen = candidates.pop(best_idx)
                selected.append(chosen)
                covered_nodes.update(PathDeduplicator.get_path_nodes(chosen))
            else:
                break

        return selected
