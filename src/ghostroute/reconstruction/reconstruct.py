"""
GhostRoute — Path Reconstruction Orchestrator
==============================================
Orchestrates depth-first traversal and heuristic scoring to construct,
rank, and summarize AttackPaths.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ghostroute.reconstruction.schema import AttackPath
from ghostroute.reconstruction.scoring import score_path
from ghostroute.reconstruction.traversal import find_time_respecting_paths

if TYPE_CHECKING:
    import networkx as nx


def reconstruct_attack_paths(
    graph: nx.MultiDiGraph,
    max_gap_seconds: int,
    min_hops: int = 2,
) -> list[AttackPath]:
    """
    Reconstruct attack paths from a MultiDiGraph, score them, and return them
    ranked descending by score.

    Parameters
    ----------
    graph: nx.MultiDiGraph
    max_gap_seconds: Configurable temporal gap boundary.
    min_hops: Minimum hops to qualify as a lateral movement path (default: 2).

    Returns
    -------
    List of AttackPath objects sorted descending by path_score.
    """
    # 1. Traversal: Find time-respecting loop-free hop lists
    raw_paths = find_time_respecting_paths(graph, max_gap_seconds, min_hops)

    # Determine source_type from graph metadata or edges
    source_type = "unknown"
    for _u, _v, _k, data in graph.edges(keys=True, data=True):
        if "source_type" in data:
            source_type = data["source_type"]
            break

    # 2. Score, build, and rank AttackPaths
    attack_paths: list[AttackPath] = []
    for hops in raw_paths:
        score = score_path(hops)
        path_obj = AttackPath.build(hops, score, source_type)
        attack_paths.append(path_obj)

    # Sort descending by path_score
    attack_paths.sort(key=lambda p: p.path_score, reverse=True)

    from ghostroute.ranking.route_ranker import AttackPathRanker
    ranked_paths = AttackPathRanker.rank_and_prioritize(attack_paths, limit=5)

    return ranked_paths
