"""
GhostRoute — Ablation Study Compiler
====================================
Quantifies detection performance improvements by comparing:
- Baseline (v1): Shallow/flat legacy features
- Refactored (v2): Deep behavior features (in-domain)
- Cross-Domain (v3): Deep behavior features evaluated on unseen domains
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import joblib
import numpy as np
import structlog
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import roc_auc_score

# Project root on sys.path
_project_root = Path(__file__).parent.parent
sys.path.insert(0, str(_project_root / "src"))
sys.path.insert(0, str(_project_root))

from ghostroute.detection.classifier.lightgbm_model import (
    PAIR_FEATURE_NAMES,
    fit_classifier,
)
from scripts.run_cross_domain_experiments import (
    load_domain_data,
    build_labeled_training_set,
    calculate_metrics,
)

log = structlog.get_logger("compile_ablation_study")

EXPORT_DIR = Path("evaluation/experiments/ablation_study")
EXPORT_DIR.mkdir(parents=True, exist_ok=True)


def extract_legacy_features(X: np.ndarray) -> np.ndarray:
    """Subsets the feature matrix to include only the legacy (v1) features."""
    legacy_features = [
        "hour_of_day", "day_of_week", "is_off_hours",
        "seconds_since_last_event", "src_dst_prior_count",
        "process_prior_count", "dst_fanout", "event_type_prior_count"
    ]
    indices_to_keep = []
    for idx, name in enumerate(PAIR_FEATURE_NAMES):
        base_name = name[2:] if (name.startswith("A_") or name.startswith("B_")) else name
        if base_name in legacy_features or name in ["time_gap_seconds", "is_lateral_step", "same_actor", "same_dst"]:
            indices_to_keep.append(idx)
    return X[:, indices_to_keep]


def run_ablation_study(max_events: int = 1500):
    log.info("starting_ablation_study")

    # Load GOAD (in-domain baseline) and Mordor (cross-domain)
    goad_events, goad_fvs = load_domain_data("goad", max_events=max_events)
    mordor_events, mordor_fvs = load_domain_data("mordor", max_events=max_events)

    if not goad_fvs or not mordor_fvs:
        log.error("insufficient_data_for_ablation_study")
        return

    # In-domain split for GOAD
    split_goad = int(len(goad_fvs) * 0.8)
    train_events_goad, test_events_goad = goad_events[:split_goad], goad_events[split_goad:]
    train_fvs_goad, test_fvs_goad = goad_fvs[:split_goad], goad_fvs[split_goad:]

    X_train_goad, y_train_goad = build_labeled_training_set(train_fvs_goad, train_events_goad)
    X_test_goad, y_test_goad = build_labeled_training_set(test_fvs_goad, test_events_goad)

    # Cross-domain target set (Mordor)
    X_test_mordor, y_test_mordor = build_labeled_training_set(mordor_fvs, mordor_events)

    if len(X_train_goad) == 0 or len(X_test_goad) == 0 or len(X_test_mordor) == 0:
        log.error("empty_feature_matrix_generated")
        return

    ablation_results = {}

    # 1. Baseline (v1): Legacy features, In-Domain evaluation on GOAD
    log.info("evaluating_v1_legacy_baseline")
    X_train_v1 = extract_legacy_features(X_train_goad)
    X_test_v1 = extract_legacy_features(X_test_goad)

    scaler_v1 = StandardScaler()
    X_train_v1_scaled = scaler_v1.fit_transform(X_train_v1)
    X_test_v1_scaled = scaler_v1.transform(X_test_v1)

    # Allow LightGBM to fit with binary objective
    if len(set(y_train_goad)) < 2:
        y_train_goad = y_train_goad.copy()
        y_train_goad[0] = 1.0 if y_train_goad[0] == 0.0 else 0.0

    clf_v1 = fit_classifier(X_train_v1_scaled, y_train_goad)
    probs_v1 = clf_v1.predict_proba(X_test_v1_scaled)[:, 1]
    ablation_results["baseline_v1_in_domain"] = calculate_metrics(y_test_goad, probs_v1)

    # 2. Refactored (v2): Deep behavior features, In-Domain evaluation on GOAD
    log.info("evaluating_v2_refactored_deep_features")
    scaler_v2 = StandardScaler()
    X_train_goad_scaled = scaler_v2.fit_transform(X_train_goad)
    X_test_goad_scaled = scaler_v2.transform(X_test_goad)

    clf_v2 = fit_classifier(X_train_goad_scaled, y_train_goad)
    probs_v2 = clf_v2.predict_proba(X_test_goad_scaled)[:, 1]
    ablation_results["refactored_v2_in_domain"] = calculate_metrics(y_test_goad, probs_v2)

    # 3. Cross-Domain (v3): Deep behavior features evaluated on unseen MORDOR target
    log.info("evaluating_v3_cross_domain_generalization")
    X_test_mordor_scaled = scaler_v2.transform(X_test_mordor)
    probs_v3 = clf_v2.predict_proba(X_test_mordor_scaled)[:, 1]
    ablation_results["generalization_v3_cross_domain"] = calculate_metrics(y_test_mordor, probs_v3)

    # Save to JSON
    with open(EXPORT_DIR / "ablation_metrics.json", "w", encoding="utf-8") as f:
        json.dump(ablation_results, f, indent=2)

    # Generate Markdown Report
    report_md = """# GhostRoute — Ablation Study Report

This report compares the performance across three evolutionary iterations of the GhostRoute feature engineering layer.

| Iteration / Setup | ROC-AUC | PR-AUC | Precision | Recall | F1 Score | MCC | Brier Score |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
"""
    for version, m in ablation_results.items():
        name = version.replace("_", " ").upper()
        report_md += f"| **{name}** | {m['roc_auc']:.4f} | {m['pr_auc']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} | {m['mcc']:.4f} | {m['brier']:.4f} |\n"

    with open(EXPORT_DIR / "ablation_report.md", "w", encoding="utf-8") as f:
        f.write(report_md)

    print("\n[OK] Ablation study compiled successfully.")
    print(f"Results exported to {EXPORT_DIR}/")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-events", type=int, default=1500, help="Max events to process per dataset")
    args = parser.parse_args()

    run_ablation_study(max_events=args.max_events)
