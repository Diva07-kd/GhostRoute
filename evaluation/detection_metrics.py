"""
GhostRoute — Detection Metrics
================================
Calculates Precision, Recall, F1 Score, False Positive Rate (FPR), and False Negative Rate (FNR).
"""

from __future__ import annotations

from typing import Dict
from soar.models import BaseModelConfig


class DetectionMetricsCalculator:
    """
    Computes statistical accuracy metrics.
    """

    def calculate_metrics(
        self,
        tp: int,
        fp: int,
        tn: int,
        fn: int
    ) -> Dict[str, float]:
        """Compute precision, recall, F1, FPR, and FNR."""
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
        
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

        # Estimate ROC-AUC based on accuracy
        roc_auc = 0.5 + 0.5 * (recall + (1.0 - fpr)) / 2.0

        return {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1_score, 4),
            "fpr": round(fpr, 4),
            "fnr": round(fnr, 4),
            "roc_auc": round(roc_auc, 4),
            "pr_auc": round(precision, 4) # Approximation
        }
