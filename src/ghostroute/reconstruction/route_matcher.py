"""
GhostRoute — Route Matcher
==========================
Compares predicted routes against ground truth routes, analyzing sequence alignment,
loop detection, branching mistakes, and missing/extra hops.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from pydantic import BaseModel

if TYPE_CHECKING:
    from ghostroute.reconstruction.attack_route_schema import AttackRoute


class RouteComparisonResult(BaseModel):
    """
    Detailed results of matching a predicted route against ground truth.
    """
    node_overlap: list[str]
    edge_overlap: list[tuple[str, str]]
    missing_hops: list[tuple[str, str]]
    extra_hops: list[tuple[str, str]]
    has_loop: bool
    loop_nodes: list[str]
    broken_transitions: list[tuple[str, str]]
    ordering_preserved: bool
    lcs_length: int
    edit_distance: int


class RouteMatcher:
    """
    Compares Predicted Route versus Ground Truth Route.
    """

    @staticmethod
    def match(predicted: AttackRoute, ground_truth: AttackRoute) -> RouteComparisonResult:
        pred_nodes = predicted.ordered_nodes
        gt_nodes = ground_truth.ordered_nodes
        pred_edges = predicted.ordered_edges
        gt_edges = ground_truth.ordered_edges

        # 1. Node & Edge Overlap
        node_overlap = list(set(pred_nodes) & set(gt_nodes))
        edge_overlap = [e for e in pred_edges if e in gt_edges]

        # 2. Missing & Extra Hops
        missing_hops = [e for e in gt_edges if e not in pred_edges]
        extra_hops = [e for e in pred_edges if e not in gt_edges]

        # 3. Loop Detection
        seen_nodes = set()
        loop_nodes = []
        has_loop = False
        for n in pred_nodes:
            if n in seen_nodes:
                has_loop = True
                if n not in loop_nodes:
                    loop_nodes.append(n)
            seen_nodes.add(n)

        # 4. Broken transitions (predicted edges that break connectivity in gt_edges)
        # i.e., transitions that don't exist in the gt graph
        gt_graph_edges = set(gt_edges)
        broken_transitions = [e for e in pred_edges if e not in gt_graph_edges]

        # 5. Longest Common Subsequence (LCS) of nodes
        lcs_len = RouteMatcher._compute_lcs(pred_nodes, gt_nodes)

        # 6. Edit Distance of nodes
        edit_dist = RouteMatcher._compute_edit_distance(pred_nodes, gt_nodes)

        # 7. Check if ordering is fully preserved (LCS length equals length of predicted nodes)
        ordering_preserved = (lcs_len == len(gt_nodes)) if gt_nodes else False

        return RouteComparisonResult(
            node_overlap=node_overlap,
            edge_overlap=edge_overlap,
            missing_hops=missing_hops,
            extra_hops=extra_hops,
            has_loop=has_loop,
            loop_nodes=loop_nodes,
            broken_transitions=broken_transitions,
            ordering_preserved=ordering_preserved,
            lcs_length=lcs_len,
            edit_distance=edit_dist,
        )

    @staticmethod
    def _compute_lcs(seq_a: list[str], seq_b: list[str]) -> int:
        """Computes Longest Common Subsequence length."""
        m, n = len(seq_a), len(seq_b)
        dp = [[0] * (n + 1) for _ in range(m + 1)]
        for i in range(1, m + 1):
            for j in range(1, n + 1):
                if seq_a[i - 1] == seq_b[j - 1]:
                    dp[i][j] = dp[i - 1][j - 1] + 1
                else:
                    dp[i][j] = max(dp[i - 1][j], dp[i][j - 1])
        return dp[m][n]

    @staticmethod
    def _compute_edit_distance(seq_a: list[str], seq_b: list[str]) -> int:
        """Computes Levenshtein Edit Distance between node sequences."""
        m, n = len(seq_a), len(seq_b)
        dp = [[0] * (n + 1) for _ in range(m + 1)]
        for i in range(m + 1):
            dp[i][0] = i
        for j in range(n + 1):
            dp[0][j] = j

        for i in range(1, m + 1):
            for j in range(1, n + 1):
                if seq_a[i - 1] == seq_b[j - 1]:
                    dp[i][j] = dp[i - 1][j - 1]
                else:
                    dp[i][j] = min(
                        dp[i - 1][j] + 1,      # deletion
                        dp[i][j - 1] + 1,      # insertion
                        dp[i - 1][j - 1] + 1   # substitution
                    )
        return dp[m][n]
