"""
GhostRoute — Path Deduplication
===============================
Reduces analyst fatigue by merging or suppressing nearly identical attack paths using Jaccard Similarity.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.reconstruction.schema import AttackPath


class PathDeduplicator:
    """
    Deduplicates attack routes sharing excessive node overlap.
    """

    @staticmethod
    def get_path_nodes(path: AttackPath) -> set[str]:
        nodes = set()
        for h in path.hops:
            nodes.add(h.src_entity)
            if h.dst_entity:
                nodes.add(h.dst_entity)
        return nodes

    @classmethod
    def compute_jaccard_similarity(cls, path_a: AttackPath, path_b: AttackPath) -> float:
        nodes_a = cls.get_path_nodes(path_a)
        nodes_b = cls.get_path_nodes(path_b)
        
        if not nodes_a or not nodes_b:
            return 0.0

        intersection = nodes_a & nodes_b
        union = nodes_a | nodes_b
        return len(intersection) / len(union)

    @classmethod
    def deduplicate(cls, paths: list[AttackPath], threshold: float = 0.85) -> list[AttackPath]:
        """
        Deduplicates a list of paths by keeping only the highest scoring path among highly similar groups.
        """
        # Sort paths descending by score first
        sorted_paths = sorted(paths, key=lambda p: p.path_score, reverse=True)
        unique_paths: list[AttackPath] = []

        for p in sorted_paths:
            is_dup = False
            for existing in unique_paths:
                sim = cls.compute_jaccard_similarity(p, existing)
                if sim >= threshold:
                    is_dup = True
                    break
            if not is_dup:
                unique_paths.append(p)

        return unique_paths
