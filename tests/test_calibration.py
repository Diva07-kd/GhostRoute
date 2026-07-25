"""
Unit tests for confidence calibration logic.
"""

from __future__ import annotations

import numpy as np
from ghostroute.confidence.calibration import ConfidenceCalibrator


def test_calibration_platt_scaling():
    # Verify that Platt scaling maps inputs to valid probability range [0.0, 1.0]
    p1 = ConfidenceCalibrator.platt_scaling(0.0)
    p2 = ConfidenceCalibrator.platt_scaling(1.0)
    
    assert 0.0 <= p1 <= 1.0
    assert 0.0 <= p2 <= 1.0
    # Platt scaling logistic curve should map higher raw scores to higher probabilities
    assert p2 > p1


def test_calibration_diagnostics():
    y_true = np.array([1, 0, 1, 1, 0])
    y_prob = np.array([0.9, 0.1, 0.85, 0.7, 0.25])

    brier = ConfidenceCalibrator.calculate_brier_score(y_true, y_prob)
    nll = ConfidenceCalibrator.calculate_nll(y_true, y_prob)
    ece = ConfidenceCalibrator.calculate_ece(y_true, y_prob)
    mce = ConfidenceCalibrator.calculate_mce(y_true, y_prob)

    assert brier >= 0.0
    assert nll >= 0.0
    assert 0.0 <= ece <= 1.0
    assert 0.0 <= mce <= 1.0
