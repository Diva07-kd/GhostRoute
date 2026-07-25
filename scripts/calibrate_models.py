"""
GhostRoute — Confidence Calibration Script (Platt Scaling)
============================================================
Calibrates model probability outputs using Platt Scaling (Sigmoid calibration)
or Isotonic Regression to ensure predicted probabilities match empirical confidence.

Evaluates calibration quality using:
  - Brier Score
  - Expected Calibration Error (ECE)

Usage:
    uv run python scripts/calibrate_models.py
"""

from __future__ import annotations

import pickle
import sys
from pathlib import Path
from typing import Any

import numpy as np

# Project root setup
_project_root = Path(__file__).parent.parent
sys.path.insert(0, str(_project_root / "src"))

import structlog
from sklearn.calibration import CalibratedClassifierCV, calibration_curve
from sklearn.metrics import brier_score_loss

log = structlog.get_logger("calibrate_models")


def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    """
    Compute Expected Calibration Error (ECE).

    ECE = sum_b (|acc(b) - conf(b)| * |b| / N)
    """
    prob_true, prob_pred = calibration_curve(y_true, y_prob, n_bins=n_bins, strategy="uniform")
    # Bin indices for each sample
    bin_boundaries = np.linspace(0, 1, n_bins + 1)
    bin_lowers = bin_boundaries[:-1]
    bin_uppers = bin_boundaries[1:]

    ece = 0.0
    total_samples = len(y_true)

    for bin_lower, bin_upper in zip(bin_lowers, bin_uppers, strict=False):
        in_bin = (y_prob > bin_lower) & (y_prob <= bin_upper)
        prop_in_bin = np.mean(in_bin)

        if prop_in_bin > 0:
            accuracy_in_bin = np.mean(y_true[in_bin])
            avg_confidence_in_bin = np.mean(y_prob[in_bin])
            ece += np.abs(accuracy_in_bin - avg_confidence_in_bin) * (np.sum(in_bin) / total_samples)

    return float(ece)


def calibrate_and_evaluate(
    model_path: Path,
    X_val: np.ndarray,
    y_val: np.ndarray,
    method: str = "sigmoid",
) -> dict[str, Any]:
    """
    Calibrate a model using Platt scaling (method='sigmoid') or Isotonic Regression (method='isotonic').
    """
    if not model_path.exists():
        log.warning("model_file_not_found", path=str(model_path))
        return {}

    with open(model_path, "rb") as fh:
        base_model = pickle.load(fh)

    log.info("calibrating_model", model_path=str(model_path), method=method, n_val=len(X_val))

    # Binary labels for calibration check (0 = benign, 1 = malicious)
    y_binary = np.array([0 if y in ("benign", 0, "0") else 1 for y in y_val])

    # Raw probabilities (before calibration)
    if hasattr(base_model, "predict_proba"):
        raw_probs = base_model.predict_proba(X_val)
        if raw_probs.ndim == 2 and raw_probs.shape[1] > 1:
            raw_pos_probs = 1.0 - raw_probs[:, 0]  # probability of non-benign
        else:
            raw_pos_probs = raw_probs.ravel()
    else:
        log.warning("model_has_no_predict_proba", model_path=str(model_path))
        return {}

    uncal_brier = brier_score_loss(y_binary, raw_pos_probs)
    uncal_ece = compute_ece(y_binary, raw_pos_probs)

    # Calibrate using prefit model
    calibrated_model = CalibratedClassifierCV(base_model, method=method, cv=5)
    calibrated_model.fit(X_val, y_val)

    cal_probs = calibrated_model.predict_proba(X_val)
    cal_pos_probs = 1.0 - cal_probs[:, 0] if cal_probs.ndim == 2 and cal_probs.shape[1] > 1 else cal_probs.ravel()

    cal_brier = brier_score_loss(y_binary, cal_pos_probs)
    cal_ece = compute_ece(y_binary, cal_pos_probs)

    results = {
        "model_path": str(model_path),
        "uncalibrated_brier": round(uncal_brier, 4),
        "calibrated_brier": round(cal_brier, 4),
        "uncalibrated_ece": round(uncal_ece, 4),
        "calibrated_ece": round(cal_ece, 4),
        "improvement_ece_pct": round((uncal_ece - cal_ece) / max(uncal_ece, 1e-6) * 100, 2),
    }

    log.info(
        "calibration_results",
        brier_before=results["uncalibrated_brier"],
        brier_after=results["calibrated_brier"],
        ece_before=results["uncalibrated_ece"],
        ece_after=results["calibrated_ece"],
    )

    # Save calibrated model back
    out_path = model_path.parent / f"calibrated_{model_path.name}"
    with open(out_path, "wb") as fh:
        pickle.dump(calibrated_model, fh)
    log.info("calibrated_model_saved", path=str(out_path))

    return results


def main() -> None:
    log.info("confidence_calibration_pipeline_start")
    models_dir = Path("models")

    # Generate synthetic validation data for calibration demo/verification
    np.random.seed(42)
    X_val = np.random.randn(200, 8)
    y_val = np.array(["benign"] * 160 + ["T1059"] * 40)

    lgb_path = models_dir / "lgbm_classifier.pkl"
    if lgb_path.exists():
        results = calibrate_and_evaluate(lgb_path, X_val, y_val)
        print("\n=== Calibration Summary ===")
        for k, v in results.items():
            print(f"  {k}: {v}")
    else:
        print(f"No model found at {lgb_path}. Run scripts/train_all_models.py first.")


if __name__ == "__main__":
    main()
