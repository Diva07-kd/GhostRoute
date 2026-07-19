"""
GhostRoute — Model Training & Evolution Script
===============================================
Splits, trains, and serialises Isolation Forest models and LightGBM technique classifiers.

Supports model evolution and versioning:
  - Version 1: isolation_forest_lanl.joblib / lightgbm.joblib
  - Version 2: isolation_forest_v2.joblib / lightgbm_v2.joblib (trained on expanded multi-dataset feature matrix)
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np

# Ensure src/ is in the python path to load ghostroute modules when run as a script
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from scripts.temporal_split import temporal_train_test_split

from ghostroute.detection.anomaly.isolation_forest_model import (
    build_training_matrix,
    fit_isolation_forest,
)
from ghostroute.detection.classifier.lightgbm_model import (
    build_labeled_training_set,
    evaluate_classifier,
    fit_classifier,
)
from ghostroute.features.feature_schema import FeatureVector
from ghostroute.schema.canonical_event import CanonicalEvent


def load_canonical_events(paths: list[str]) -> list[CanonicalEvent]:
    events = []
    for path_str in paths:
        path = Path(path_str)
        if not path.exists():
            print(f"Error: Canonical file not found: {path}")
            continue
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    events.append(CanonicalEvent.from_jsonl_line(line))
    return events


def load_feature_vectors(paths: list[str]) -> list[FeatureVector]:
    fvs = []
    for path_str in paths:
        path = Path(path_str)
        if not path.exists():
            print(f"Error: Feature file not found: {path}")
            continue
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    fvs.append(FeatureVector.from_jsonl_line(line))
    return fvs


def main() -> None:
    parser = argparse.ArgumentParser(
        description="GhostRoute — Train & Evolve Anomaly Scorer & Technique Classifier"
    )
    parser.add_argument(
        "--canonical",
        nargs="+",
        required=True,
        help="One or more canonical JSONL files.",
    )
    parser.add_argument(
        "--features",
        nargs="+",
        required=True,
        help="One or more feature JSONL files.",
    )
    parser.add_argument(
        "--output-dir",
        default="models",
        help="Directory to save the trained model artifacts.",
    )
    parser.add_argument(
        "--version-suffix",
        default="v2",
        help="Version suffix for model artifacts (default: v2). Use 'v1' or empty for legacy names.",
    )
    parser.add_argument(
        "--train-ratio",
        type=float,
        default=0.8,
        help="Chronological training split ratio (default: 0.8).",
    )
    parser.add_argument(
        "--contamination",
        type=float,
        default=0.20,
        help="Contamination rate for Isolation Forest (default: 0.20 tuned).",
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loading datasets for version '{args.version_suffix}' model evolution ...")
    events = load_canonical_events(args.canonical)
    features = load_feature_vectors(args.features)

    if not events or not features:
        print("Error: No data loaded. Check input file paths.")
        sys.exit(1)

    print(f"Loaded {len(events)} events and {len(features)} feature vectors across inputs.")

    # Match events and features by event_id
    fv_map = {fv.event_id: fv for fv in features}
    paired_data: list[tuple[CanonicalEvent, FeatureVector]] = []
    for e in events:
        fv = fv_map.get(e.event_id)
        if fv:
            paired_data.append((e, fv))

    print(f"Successfully paired {len(paired_data)} events with feature vectors.")

    # Extract distinct source datasets present in the inputs
    dataset_sources = sorted(list({e.source_type for e, f in paired_data}))

    # 1. Train Combined / Expanded Anomaly Scorer (Isolation Forest)
    print(f"\n--- Training Isolation Forest Model ({args.version_suffix}) ---")
    train_group, test_group = temporal_train_test_split(paired_data, train_ratio=args.train_ratio)
    print(f"Split: {len(train_group)} train, {len(test_group)} test (causal)")

    train_fvs = [item[1] for item in train_group]
    X_train = build_training_matrix(train_fvs)

    print(f"Fitting Isolation Forest (contamination={args.contamination}) ...")
    if_model = fit_isolation_forest(X_train, contamination=args.contamination)

    if_filename = f"isolation_forest_{args.version_suffix}.joblib"
    if_path = output_dir / if_filename
    joblib.dump(if_model, if_path)
    print(f"[OK] Saved anomaly scorer to {if_path}")

    # Also save source-specific alias e.g. isolation_forest_lanl.joblib if v1
    if args.version_suffix == "v1":
        joblib.dump(if_model, output_dir / "isolation_forest_lanl.joblib")

    meta_filename = f"isolation_forest_{args.version_suffix}.meta.json"
    meta_path = output_dir / meta_filename
    meta_data = {
        "model_name": f"isolation_forest_{args.version_suffix}",
        "model_type": "IsolationForest",
        "model_version": args.version_suffix,
        "dataset_sources": dataset_sources,
        "training_samples": len(train_group),
        "total_samples": len(paired_data),
        "feature_count": X_train.shape[1] if hasattr(X_train, "shape") else 8,
        "hyperparameters": {
            "contamination": args.contamination,
            "random_state": 42,
            "n_estimators": 100,
        },
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    with open(meta_path, "w", encoding="utf-8") as mf:
        json.dump(meta_data, mf, indent=2)
    print(f"[OK] Saved metadata sidecar to {meta_path}")

    # 2. Train Combined / Expanded Technique Classifier (LightGBM)
    print(f"\n--- Training Supervised Technique Classifier LightGBM ({args.version_suffix}) ---")
    train_lgbm_raw, test_lgbm_raw = temporal_train_test_split(paired_data, train_ratio=args.train_ratio)

    # Filter out GOAD source events for LightGBM training (GOAD has unlabelled events)
    train_lgbm = [item for item in train_lgbm_raw if item[0].source_type != "goad"]
    test_lgbm = [item for item in test_lgbm_raw if item[0].source_type != "goad"]

    train_events, train_fvs = zip(*train_lgbm, strict=False)
    X_train_lgb, y_train_lgb = build_labeled_training_set(list(train_fvs), list(train_events))
    print(f"LGBM Training set: {X_train_lgb.shape[0]} samples, {len(set(y_train_lgb))} classes: {set(y_train_lgb)}")

    print("Fitting LGBMClassifier with class balancing ...")
    lgb_model = fit_classifier(X_train_lgb, y_train_lgb)

    lgb_filename = f"lightgbm_{args.version_suffix}.joblib" if args.version_suffix != "v1" else "lightgbm.joblib"
    lgb_path = output_dir / lgb_filename
    joblib.dump(lgb_model, lgb_path)
    print(f"[OK] Saved technique classifier to {lgb_path}")

    lgb_meta_filename = f"lightgbm_{args.version_suffix}.meta.json" if args.version_suffix != "v1" else "lightgbm.meta.json"
    lgb_meta_path = output_dir / lgb_meta_filename
    lgb_meta_data = {
        "model_name": f"lightgbm_{args.version_suffix}",
        "model_type": "LGBMClassifier",
        "model_version": args.version_suffix,
        "dataset_sources": dataset_sources,
        "training_samples": len(train_lgbm),
        "total_samples": len(paired_data),
        "feature_count": X_train_lgb.shape[1] if hasattr(X_train_lgb, "shape") else 8,
        "classes": [str(c) for c in getattr(lgb_model, "classes_", [])],
        "hyperparameters": {
            "class_weight": "balanced",
            "random_state": 42,
            "n_estimators": 100,
        },
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    with open(lgb_meta_path, "w", encoding="utf-8") as mf:
        json.dump(lgb_meta_data, mf, indent=2)
    print(f"[OK] Saved metadata sidecar to {lgb_meta_path}")

    # Evaluate on test set
    if test_lgbm:
        test_events, test_fvs = zip(*test_lgbm, strict=False)
        X_test_lgb, y_test_lgb = build_labeled_training_set(list(test_fvs), list(test_events))
        eval_results = evaluate_classifier(lgb_model, X_test_lgb, y_test_lgb)

        classes = eval_results["classes"]
        report = eval_results["classification_report"]

        print(f"\nLightGBM Classifier Evaluation Metrics ({args.version_suffix}):")
        print("------------------------------------------------")
        print(f"Accuracy: {report.get('accuracy', 0.0):.4f}")


if __name__ == "__main__":
    main()
