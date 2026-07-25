"""
GhostRoute — Path Clustering
============================
Clusters multiple overlapping attack routes into logical Attack Campaign Groups.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from ghostroute.ranking.path_deduplicator import PathDeduplicator

if TYPE_CHECKING:
    from ghostroute.reconstruction.schema import AttackPath


class PathClusterer:
    """
    Groups similar attack paths into logical campaigns using Jaccard Similarity.
    """

    @staticmethod
    def cluster_paths(paths: list[AttackPath], threshold: float = 0.60) -> list[dict[str, Any]]:
        """
        Clusters paths and returns a list of dictionaries with keys:
          - 'representative_route': AttackPath
          - 'cluster_size': int
          - 'paths': list[AttackPath]
          - 'average_confidence': float
          - 'shared_assets': list[str]
          - 'common_evidence': list[str]
        """
        if not paths:
            return []

        clusters: list[list[AttackPath]] = []

        # Simple single-linkage clustering
        for p in paths:
            placed = False
            for c in clusters:
                # Compare to representative (first element in cluster, which has highest score)
                sim = PathDeduplicator.compute_jaccard_similarity(p, c[0])
                if sim >= threshold:
                    c.append(p)
                    placed = True
                    break
            if not placed:
                clusters.append([p])

        cluster_summaries = []
        for c in clusters:
            # Sort cluster paths descending by score
            c.sort(key=lambda p: p.path_score, reverse=True)
            rep = c[0]

            # Common evidence rules and shared assets across all cluster paths
            shared_assets = PathDeduplicator.get_path_nodes(rep)
            common_rules = set(rep.hops[0].rule_match_ids) if rep.hops else set()

            for p in c[1:]:
                shared_assets &= PathDeduplicator.get_path_nodes(p)
                path_rules = set()
                for h in p.hops:
                    for rule in h.rule_match_ids:
                        path_rules.add(rule)
                common_rules &= path_rules

            avg_conf = sum(p.path_score for p in c) / len(c)

            cluster_summaries.append({
                "representative_route": rep,
                "cluster_size": len(c),
                "paths": c,
                "average_confidence": float(avg_conf),
                "shared_assets": list(shared_assets),
                "common_evidence": list(common_rules),
            })

        # Sort clusters descending by cluster size, then by representative route score
        cluster_summaries.sort(key=lambda item: (-item["cluster_size"], -item["representative_route"].path_score))
        return cluster_summaries
