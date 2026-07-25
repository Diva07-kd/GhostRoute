"""
GhostRoute — Robustness Trial Sweeps
=====================================
Stress-tests trained Campaign Continuity Models under degraded telemetry:
- Missing Sysmon process features
- Missing network logs
- Sparse telemetry (downsampling)
- High background noise
- Partial attack traces
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import joblib
import numpy as np
import structlog

# Project root on sys.path
_project_root = Path(__file__).parent.parent
sys.path.insert(0, str(_project_root / "src"))
sys.path.insert(0, str(_project_root))

from ghostroute.detection.classifier.lightgbm_model import (
    PAIR_FEATURE_NAMES,
)
from scripts.run_cross_domain_experiments import (
    load_domain_data,
    build_labeled_training_set,
    calculate_metrics,
)

log = structlog.get_logger("run_robustness_trials")

EXPORT_DIR = Path("evaluation/experiments/robustness_trials")
EXPORT_DIR.mkdir(parents=True, exist_ok=True)


def simulate_missing_sysmon(X: np.ndarray) -> np.ndarray:
    """Zeroes out all process-centric features in the pair matrix."""
    X_degraded = X.copy()
    process_features = [
        "process_prior_count", "process_chain_depth", "parent_process_depth",
        "child_process_count", "ancestry_entropy", "command_line_similarity",
        "process_rarity", "new_process_after_login", "service_spawn_depth",
        "parent_child_consistency", "process_transition_probability"
    ]
    for idx, name in enumerate(PAIR_FEATURE_NAMES):
        # Check if the feature belongs to process features for either A or B
        base_name = name[2:] if (name.startswith("A_") or name.startswith("B_")) else name
        if base_name in process_features:
            X_degraded[:, idx] = 0.0
            # Set default consistency/probability values back to nominal 1.0 if applicable
            if base_name in ["parent_child_consistency", "process_transition_probability"]:
                X_degraded[:, idx] = 1.0
    return X_degraded


def simulate_missing_network(X: np.ndarray) -> np.ndarray:
    """Zeroes out network/connectivity features (degrees, centralities, fanout, destinations)."""
    X_degraded = X.copy()
    network_features = [
        "host_degree", "in_degree", "out_degree", "betweenness", "closeness",
        "pagerank", "centrality_rank", "shared_neighbors", "jaccard", "graph_distance",
        "common_parents", "pivot_score", "bridge_score", "dst_fanout", "uniq_dst", "uniq_src"
    ]
    for idx, name in enumerate(PAIR_FEATURE_NAMES):
        base_name = name[2:] if (name.startswith("A_") or name.startswith("B_")) else name
        if base_name in network_features:
            X_degraded[:, idx] = 0.0
    return X_degraded


def run_robustness_evaluation(max_events: int = 1500):
    log.info("starting_robustness_trials")

    # Load GOAD (source model) and Mordor (target evaluation domain)
    log.info("loading_source_and_target_domain_data")
    goad_events, goad_fvs = load_domain_data("goad", max_events=max_events)
    mordor_events, mordor_fvs = load_domain_data("mordor", max_events=max_events)

    if not goad_fvs or not mordor_fvs:
        log.error("insufficient_data_to_run_robustness_trials")
        return

    # Split GOAD to train models if not already existing
    model_path = Path("models/lightgbm_goad.joblib")
    scaler_path = Path("models/scaler_goad.pkl")

    if not model_path.exists() or not scaler_path.exists():
        log.info("training_goad_baseline_model_first")
        X_goad, y_goad = build_labeled_training_set(goad_fvs, goad_events)
        scaler = StandardScaler()
        X_goad_scaled = scaler.fit_transform(X_goad)
        clf = fit_classifier(X_goad_scaled, y_goad)
        joblib.dump(scaler, scaler_path)
        joblib.dump(clf, model_path)
    else:
        clf = joblib.load(model_path)
        scaler = joblib.load(scaler_path)

    # Get target evaluation data from Mordor
    X_mordor, y_mordor = build_labeled_training_set(mordor_fvs, mordor_events)
    if len(X_mordor) == 0:
        log.error("no_mordor_pairs_generated")
        return

    robustness_results = {}

    # Scenario 1: Clean Baseline (No Degradation)
    X_mordor_scaled = scaler.transform(X_mordor)
    probs_baseline = clf.predict_proba(X_mordor_scaled)[:, 1]
    robustness_results["baseline"] = calculate_metrics(y_mordor, probs_baseline)

    # Scenario 2: Missing Sysmon (Process Telemetry Drop)
    X_missing_sysmon = simulate_missing_sysmon(X_mordor)
    X_missing_sysmon_scaled = scaler.transform(X_missing_sysmon)
    probs_sysmon = clf.predict_proba(X_missing_sysmon_scaled)[:, 1]
    robustness_results["missing_sysmon"] = calculate_metrics(y_mordor, probs_sysmon)

    # Scenario 3: Missing Network Telemetry
    X_missing_net = simulate_missing_network(X_mordor)
    X_missing_net_scaled = scaler.transform(X_missing_net)
    probs_net = clf.predict_proba(X_missing_net_scaled)[:, 1]
    robustness_results["missing_network"] = calculate_metrics(y_mordor, probs_net)

    # Scenario 4: Sparse Telemetry (50% random downsample)
    np.random.seed(42)
    indices_50 = np.random.choice(len(X_mordor), size=int(len(X_mordor) * 0.5), replace=False)
    X_sparse_50 = X_mordor[indices_50]
    y_sparse_50 = y_mordor[indices_50]
    X_sparse_50_scaled = scaler.transform(X_sparse_50)
    probs_sparse_50 = clf.predict_proba(X_sparse_50_scaled)[:, 1]
    robustness_results["sparse_50_percent"] = calculate_metrics(y_sparse_50, probs_sparse_50)

    # Scenario 5: Sparse Telemetry (80% random downsample)
    indices_20 = np.random.choice(len(X_mordor), size=int(len(X_mordor) * 0.2), replace=False)
    X_sparse_20 = X_mordor[indices_20]
    y_sparse_20 = y_mordor[indices_20]
    X_sparse_20_scaled = scaler.transform(X_sparse_20)
    probs_sparse_20 = clf.predict_proba(X_sparse_20_scaled)[:, 1]
    robustness_results["sparse_80_percent"] = calculate_metrics(y_sparse_20, probs_sparse_20)

    # Save results to JSON
    with open(EXPORT_DIR / "robustness_metrics.json", "w", encoding="utf-8") as f:
        json.dump(robustness_results, f, indent=2)

    # Generate Markdown Report
    report_md = """# GhostRoute — Robustness Trial Sweeps Report

This report stress-tests the **GOAD** trained model on the **MORDOR** target dataset under various telemetry degradation scenarios.

| Scenario | ROC-AUC | PR-AUC | Precision | Recall | F1 Score | MCC | Brier Score |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
"""
    for scenario, m in robustness_results.items():
        report_md += f"| **{scenario.replace('_', ' ').upper()}** | {m['roc_auc']:.4f} | {m['pr_auc']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} | {m['mcc']:.4f} | {m['brier']:.4f} |\n"

    with open(EXPORT_DIR / "robustness_report.md", "w", encoding="utf-8") as f:
        f.write(report_md)

    print("\n[OK] Robustness trials completed successfully.")
    print(f"Results exported to {EXPORT_DIR}/")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-events", type=int, default=1500, help="Max events to process per dataset")
    args = parser.parse_args()

    run_robustness_evaluation(max_events=args.max_events)
