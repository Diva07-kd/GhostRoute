"""
GhostRoute — Confidence Calibration
===================================
Implements scaling and calibration diagnostics for PECM confidence estimates.
"""

from __future__ import annotations

import math
import numpy as np


class ConfidenceCalibrator:
    """
    Calibrates confidence scores using Platt scaling, Temperature scaling, and diagnostic metrics.
    """

    @staticmethod
    def platt_scaling(score: float, a: float = -10.0, b: float = 2.5) -> float:
        """
        Platt Scaling (logistic scaling):
        P(correct) = 1 / (1 + exp(a * score + b))
        """
        try:
            val = 1.0 / (1.0 + math.exp(a * score + b))
            return float(val)
        except Exception:
            return score

    @staticmethod
    def temperature_scaling(logits: np.ndarray, temperature: float = 1.5) -> np.ndarray:
        """
        Applies Temperature Scaling to logit predictions.
        """
        t = max(temperature, 0.1)
        return logits / t

    @staticmethod
    def calculate_brier_score(y_true: np.ndarray, y_prob: np.ndarray) -> float:
        """
        Brier Score Loss: Mean squared difference between predicted probability and actual outcome.
        """
        if len(y_true) == 0:
            return 0.0
        return float(np.mean((y_prob - y_true) ** 2))

    @staticmethod
    def calculate_nll(y_true: np.ndarray, y_prob: np.ndarray) -> float:
        """
        Negative Log Likelihood (cross-entropy loss).
        """
        if len(y_true) == 0:
            return 0.0
        eps = 1e-15
        y_prob = np.clip(y_prob, eps, 1 - eps)
        loss = - (y_true * np.log(y_prob) + (1 - y_true) * np.log(1 - y_prob))
        return float(np.mean(loss))

    @staticmethod
    def calculate_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 5) -> float:
        """
        Expected Calibration Error (ECE):
        Weighted average of absolute difference between accuracy and confidence across bins.
        """
        if len(y_true) == 0:
            return 0.0

        bin_boundaries = np.linspace(0, 1, n_bins + 1)
        ece = 0.0
        n_samples = len(y_true)

        for i in range(n_bins):
            bin_lower = bin_boundaries[i]
            bin_upper = bin_boundaries[i + 1]

            in_bin = (y_prob >= bin_lower) & (y_prob < bin_upper)
            prop_in_bin = np.mean(in_bin)

            if prop_in_bin > 0:
                accuracy_in_bin = np.mean(y_true[in_bin])
                avg_confidence_in_bin = np.mean(y_prob[in_bin])
                ece += prop_in_bin * np.abs(avg_confidence_in_bin - accuracy_in_bin)

        return float(ece)

    @staticmethod
    def calculate_mce(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 5) -> float:
        """
        Maximum Calibration Error (MCE):
        Maximum absolute difference between accuracy and confidence across all bins.
        """
        if len(y_true) == 0:
            return 0.0

        bin_boundaries = np.linspace(0, 1, n_bins + 1)
        mce = 0.0

        for i in range(n_bins):
            bin_lower = bin_boundaries[i]
            bin_upper = bin_boundaries[i + 1]

            in_bin = (y_prob >= bin_lower) & (y_prob < bin_upper)
            if np.sum(in_bin) > 0:
                accuracy_in_bin = np.mean(y_true[in_bin])
                avg_confidence_in_bin = np.mean(y_prob[in_bin])
                mce = max(mce, np.abs(avg_confidence_in_bin - accuracy_in_bin))

        return float(mce)
