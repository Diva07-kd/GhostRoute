"""
GhostRoute — Route Reconstruction Metrics
==========================================
Computes path-centric quantitative metrics comparing predicted attack routes
against ground truth attack routes.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from pydantic import BaseModel

if TYPE_CHECKING:
    from ghostroute.reconstruction.attack_route_schema import AttackRoute
    from ghostroute.reconstruction.route_matcher import RouteComparisonResult


class ReconstructionMetrics(BaseModel):
    """
    Structured metrics representing path reconstruction quality.
    """
    node_precision: float
    node_recall: float
    edge_precision: float
    edge_recall: float
    route_precision: float
    route_recall: float
    route_f1: float
    jaccard_nodes: float
    jaccard_edges: float
    lcs_ratio: float
    normalized_edit_distance: float
    evidence_coverage: float
    investigation_completeness: float
    complete_route_accuracy: float
    partial_route_accuracy: float


class RouteMetricsCalculator:
    """
    Computes reconstruction quality scores from matching outcomes.
    """

    @staticmethod
    def calculate(
        predicted: AttackRoute,
        ground_truth: AttackRoute,
        comparison: RouteComparisonResult,
    ) -> ReconstructionMetrics:
        # Number of unique entities/nodes
        len_pred_nodes = len(set(predicted.ordered_nodes))
        len_gt_nodes = len(set(ground_truth.ordered_nodes))
        
        # Number of edges/transitions
        len_pred_edges = len(predicted.ordered_edges)
        len_gt_edges = len(ground_truth.ordered_edges)

        # 1. Node Precision / Recall
        node_prec = len(comparison.node_overlap) / len_pred_nodes if len_pred_nodes > 0 else 0.0
        node_rec = len(comparison.node_overlap) / len_gt_nodes if len_gt_nodes > 0 else 0.0

        # 2. Edge Precision / Recall
        edge_prec = len(comparison.edge_overlap) / len_pred_edges if len_pred_edges > 0 else 0.0
        edge_rec = len(comparison.edge_overlap) / len_gt_edges if len_gt_edges > 0 else 0.0

        # 3. Route Precision / Recall (aggregated unique nodes and edges)
        total_pred = len_pred_nodes + len_pred_edges
        total_gt = len_gt_nodes + len_gt_edges
        total_overlap = len(comparison.node_overlap) + len(comparison.edge_overlap)

        route_prec = total_overlap / total_pred if total_pred > 0 else 0.0
        route_rec = total_overlap / total_gt if total_gt > 0 else 0.0
        route_f1 = (2 * route_prec * route_rec / (route_prec + route_rec)) if (route_prec + route_rec) > 0 else 0.0

        # 4. Jaccard Similarity
        union_nodes = set(predicted.ordered_nodes) | set(ground_truth.ordered_nodes)
        jaccard_nodes = len(comparison.node_overlap) / len(union_nodes) if union_nodes else 0.0

        union_edges = set(predicted.ordered_edges) | set(ground_truth.ordered_edges)
        jaccard_edges = len(comparison.edge_overlap) / len(union_edges) if union_edges else 0.0

        # 5. LCS Ratio
        lcs_ratio = comparison.lcs_length / len(ground_truth.ordered_nodes) if ground_truth.ordered_nodes else 0.0

        # 6. Normalized Edit Distance (between 0.0 and 1.0, where 1.0 means identical)
        max_seq_len = max(len(predicted.ordered_nodes), len(ground_truth.ordered_nodes))
        norm_edit = 1.0 - (comparison.edit_distance / max_seq_len) if max_seq_len > 0 else 1.0

        # 7. Evidence Coverage (Sigma rules match ratio)
        pred_evidence = set(predicted.evidence_ids)
        gt_evidence = set(ground_truth.evidence_ids)
        evidence_cov = len(pred_evidence & gt_evidence) / len(gt_evidence) if gt_evidence else 1.0

        # 8. Investigation Completeness (fraction of GT nodes reconstructed)
        investigation_completeness = node_rec

        # 9. Complete Route Accuracy (strict exact match)
        complete_route_accuracy = 1.0 if (
            len_pred_nodes == len_gt_nodes
            and len_pred_edges == len_gt_edges
            and comparison.edit_distance == 0
        ) else 0.0

        # 10. Partial Route Accuracy (soft sequence alignment score)
        partial_route_accuracy = lcs_ratio

        return ReconstructionMetrics(
            node_precision=node_prec,
            node_recall=node_rec,
            edge_precision=edge_prec,
            edge_recall=edge_rec,
            route_precision=route_prec,
            route_recall=route_rec,
            route_f1=route_f1,
            jaccard_nodes=jaccard_nodes,
            jaccard_edges=jaccard_edges,
            lcs_ratio=lcs_ratio,
            normalized_edit_distance=norm_edit,
            evidence_coverage=evidence_cov,
            investigation_completeness=investigation_completeness,
            complete_route_accuracy=complete_route_accuracy,
            partial_route_accuracy=partial_route_accuracy,
        )
