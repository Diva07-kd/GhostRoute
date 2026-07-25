"""
GhostRoute — Campaign Continuity Model (LightGBM)
==================================================
This module wraps LightGBM and SHAP to train the Campaign Continuity Model (CCM)
and extract transition-level model explanations.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

try:
    import lightgbm as lgb
except (ImportError, OSError):
    lgb = None

try:
    import shap
except (ImportError, OSError):
    shap = None

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import classification_report, confusion_matrix

from ghostroute.detection.schema import CampaignLinkPrediction
from ghostroute.features.pair_generator import build_pair_features, generate_pairs

if TYPE_CHECKING:
    from ghostroute.features.feature_schema import FeatureVector
    from ghostroute.schema.canonical_event import CanonicalEvent

def get_feature_names() -> list[str]:
    legacy = ["hour_of_day", "day_of_week", "is_off_hours", "seconds_since_last_event", "src_dst_prior_count", "process_prior_count", "dst_fanout", "event_type_prior_count"]
    temporal = ["auth_burst", "failed_login_ratio", "success_login_ratio", "mean_interarrival", "login_freq", "beacon_mean", "beacon_std", "time_same_user", "time_same_host", "time_lat", "rapid_reauth", "auth_entropy"]
    graph = ["host_degree", "in_degree", "out_degree", "betweenness", "closeness", "pagerank", "centrality_rank", "shared_neighbors", "jaccard", "graph_distance", "common_parents", "revisit_count", "pivot_score", "community", "bridge_score"]
    behaviour = ["lateral_speed", "privilege_depth", "cred_reuse", "admin_tools", "service_freq", "injection", "remote_exec", "cred_access", "uniq_dst", "uniq_src", "overlap", "hopping", "command_diversity", "lotl", "recon_score"]
    process = ["process_chain_depth", "parent_process_depth", "child_process_count", "ancestry_entropy", "command_line_similarity", "process_rarity", "new_process_after_login", "service_spawn_depth", "parent_child_consistency", "process_transition_probability"]
    return legacy + temporal + graph + behaviour + process

def get_pair_feature_names() -> list[str]:
    feat_names = get_feature_names()
    names_a = [f"A_{name}" for name in feat_names]
    names_b = [f"B_{name}" for name in feat_names]
    return names_a + names_b + ["time_gap_seconds", "is_lateral_step", "same_actor", "same_dst"]

PAIR_FEATURE_NAMES = get_pair_feature_names()


def build_labeled_training_set(
    feature_vectors: list[FeatureVector],
    canonical_events: list[CanonicalEvent],
) -> tuple[np.ndarray, np.ndarray]:
    """
    Generate paired features (X) and campaign link labels (y) using pair_generator.
    """
    pairs = generate_pairs(canonical_events, feature_vectors)

    X_list = []
    y_list = []

    for fv_a, fv_b, label in pairs:
        row = build_pair_features(fv_a, fv_b)
        if not X_list:
            print("DEBUG: first row length is", len(row))
        X_list.append(row)
        y_list.append(label)

    if not X_list:
        # Fallback empty matrix to prevent crashes on empty inputs
        return np.zeros((0, len(PAIR_FEATURE_NAMES)), dtype=np.float64), np.zeros((0,), dtype=np.float64)

    return np.array(X_list, dtype=np.float64), np.array(y_list, dtype=np.float64)


def fit_classifier(X_train: np.ndarray, y_train: np.ndarray) -> Any:
    """
    Fit a LightGBM binary classifier (Campaign Continuity Model) or fallback classifier.
    """
    if lgb is not None:
        model = lgb.LGBMClassifier(
            objective="binary",
            class_weight="balanced",
            random_state=42,
            n_estimators=50,
            learning_rate=0.1,
            verbose=-1,
        )
    else:
        model = HistGradientBoostingClassifier(
            class_weight="balanced",
            random_state=42,
            max_iter=50,
            learning_rate=0.1,
        )
    if len(X_train) > 0 and len(y_train) > 0:
        model.fit(X_train, y_train)
    return model


def predict_with_shap(
    model: Any,
    fv_b: FeatureVector,
    fv_a: FeatureVector | None = None,
) -> CampaignLinkPrediction:
    """
    Predict the campaign continuity probability for a pair of events (fv_a, fv_b)
    and extract SHAP feature explanations. If fv_a is missing, returns benign defaults.
    """
    if fv_a is None or model is None:
        return CampaignLinkPrediction(
            event_id=fv_b.event_id,
            predicted_class="benign",
            predicted_probability=0.0,
            shap_top_features=[],
        )

    matrix = build_pair_features(fv_a, fv_b).reshape(1, -1)
    if hasattr(model, "n_features_in_") and model.n_features_in_ is not None:
        n_expected = int(model.n_features_in_)
        if matrix.shape[1] > n_expected:
            matrix = matrix[:, :n_expected]
        elif matrix.shape[1] < n_expected:
            matrix = np.pad(matrix, ((0, 0), (0, n_expected - matrix.shape[1])), mode="constant")

    # 1. Standard prediction
    probs = model.predict_proba(matrix)[0]

    # Classes are usually [0.0, 1.0]. Check classes index
    classes = list(model.classes_)
    if 1.0 in classes:
        prob = float(probs[classes.index(1.0)])
    elif 1 in classes:
        prob = float(probs[classes.index(1)])
    else:
        prob = float(probs[-1])  # default to last class

    predicted_class = "malicious" if prob >= 0.50 else "benign"

    # 2. SHAP Explanations
    class_shap = np.zeros(len(PAIR_FEATURE_NAMES))
    if shap is not None:
        try:
            explainer = shap.TreeExplainer(model)
            shap_out = explainer.shap_values(matrix)

            # Resolve shape differences
            if isinstance(shap_out, list):
                # List of classes, pick target class index (e.g. index 1)
                pred_idx = classes.index(1.0) if 1.0 in classes else (classes.index(1) if 1 in classes else 1)
                class_shap = shap_out[pred_idx][0]
            elif isinstance(shap_out, np.ndarray):
                if shap_out.ndim == 3:
                    pred_idx = classes.index(1.0) if 1.0 in classes else (classes.index(1) if 1 in classes else 1)
                    class_shap = shap_out[0, :, pred_idx]
                elif shap_out.ndim == 2:
                    class_shap = shap_out[0]
                else:
                    class_shap = np.zeros(len(PAIR_FEATURE_NAMES))
            else:
                class_shap = np.zeros(len(PAIR_FEATURE_NAMES))
        except Exception:
            class_shap = np.zeros(len(PAIR_FEATURE_NAMES))

    # 3. Map SHAP values to feature names and sort
    shap_features: list[dict[str, str | float]] = []
    for name, val in zip(PAIR_FEATURE_NAMES, class_shap, strict=False):
        shap_features.append({"feature_name": name, "shap_value": float(val)})

    shap_features.sort(key=lambda x: abs(float(x["shap_value"])), reverse=True)
    top_3 = shap_features[:3]

    return CampaignLinkPrediction(
        event_id=fv_b.event_id,
        predicted_class=predicted_class,
        predicted_probability=prob,
        shap_top_features=top_3,
    )


def evaluate_classifier(
    model: Any, X_test: np.ndarray, y_test: np.ndarray
) -> dict[str, Any]:
    """
    Evaluate the CCM model on a paired test set.
    """
    y_pred = model.predict(X_test)
    classes = list(model.classes_)

    report_dict = classification_report(
        y_test, y_pred, labels=classes, output_dict=True, zero_division=0
    )
    try:
        cm = confusion_matrix(y_test, y_pred, labels=classes)
    except ValueError:
        cm = np.zeros((len(classes), len(classes)), dtype=int)

    return {
        "classes": classes,
        "classification_report": report_dict,
        "confusion_matrix": cm.tolist(),
    }

