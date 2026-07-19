"""
GhostRoute — LightGBM Classifier & SHAP Wrapper
================================================
This module wraps LightGBM and SHAP to train supervised lateral-movement
technique classifiers and extract feature-level model explanations.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import lightgbm as lgb
import numpy as np
import shap
from sklearn.metrics import classification_report, confusion_matrix

from ghostroute.detection.anomaly.isolation_forest_model import (
    build_training_matrix,
)
from ghostroute.detection.schema import TechniquePrediction

if TYPE_CHECKING:
    from ghostroute.features.feature_schema import FeatureVector
    from ghostroute.schema.canonical_event import CanonicalEvent

FEATURE_NAMES = [
    "hour_of_day",
    "day_of_week",
    "is_off_hours",
    "seconds_since_last_event_for_src_entity",
    "src_dst_pair_prior_count",
    "process_prior_count_for_src_entity",
    "dst_entity_fanout_for_src_entity",
    "event_type_prior_count_for_src_entity",
]


def build_labeled_training_set(
    feature_vectors: list[FeatureVector],
    canonical_events: list[CanonicalEvent],
) -> tuple[np.ndarray, np.ndarray]:
    """
    Join FeatureVectors and CanonicalEvents by event_id, exclude GOAD records,
    map null/None technique_label to 'benign', and return features (X) and labels (y).

    Parameters
    ----------
    feature_vectors: list of FeatureVector objects
    canonical_events: list of CanonicalEvent objects

    Returns
    -------
    tuple of (X, y) as numpy arrays.
    """
    # Create lookup map for canonical events by event_id
    event_map = {e.event_id: e for e in canonical_events}

    X_list = []
    y_list = []

    for fv in feature_vectors:
        event = event_map.get(fv.event_id)
        if not event:
            raise ValueError(
                f"FeatureVector event_id {fv.event_id!r} not found in CanonicalEvents."
            )

        # GOAD Exclusion check
        if event.source_type == "goad":
            raise ValueError(
                f"GOAD data source detected for event {event.event_id}. "
                "GOAD must be excluded from LightGBM supervised training."
            )

        # Build feature row using the same mapping as anomaly detection
        # (This handles sentinels for missing values)
        row = build_training_matrix([fv])[0]
        X_list.append(row)

        # Label strategy: map non-null to technique string, null/None to 'benign'
        label = event.technique_label
        if not label:
            label = "benign"
        y_list.append(str(label))

    return np.array(X_list, dtype=np.float64), np.array(y_list, dtype=object)


def fit_classifier(X_train: np.ndarray, y_train: np.ndarray) -> lgb.LGBMClassifier:
    """
    Fit a LightGBM multi-class classifier with class balancing.
    """
    model = lgb.LGBMClassifier(
        class_weight="balanced",
        random_state=42,
        n_estimators=50,
        learning_rate=0.1,
        verbose=-1,  # suppress excessive logging
    )
    model.fit(X_train, y_train)
    return model


def predict_with_shap(
    model: lgb.LGBMClassifier, feature_vector: FeatureVector
) -> TechniquePrediction:
    """
    Predict the class for a single feature vector and extract SHAP explanations.
    """
    matrix = build_training_matrix([feature_vector])

    # 1. Standard prediction
    predicted_class = str(model.predict(matrix)[0])
    probs = model.predict_proba(matrix)[0]

    # Get class list and find index of predicted class
    classes = list(model.classes_)
    pred_idx = classes.index(predicted_class)
    prob = float(probs[pred_idx])

    # 2. Extract SHAP explanations
    explainer = shap.TreeExplainer(model)
    shap_out = explainer.shap_values(matrix)

    # shap_values format varies based on binary/multiclass and SHAP versions.
    # We resolve the shape differences to get a 1D array of length n_features.
    if isinstance(shap_out, list):
        # List of 2D arrays, one per class
        class_shap = shap_out[pred_idx][0]
    elif isinstance(shap_out, np.ndarray):
        if shap_out.ndim == 3:
            # shape could be (n_samples, n_features, n_classes) or
            # (n_classes, n_samples, n_features)
            if shap_out.shape[0] == len(classes):
                class_shap = shap_out[pred_idx][0]
            elif shap_out.shape[2] == len(classes):
                class_shap = shap_out[0, :, pred_idx]
            else:
                class_shap = shap_out[0, :, 0]
        elif shap_out.ndim == 2:
            # Binary classification case
            class_shap = shap_out[0]
        else:
            class_shap = np.zeros(matrix.shape[1])
    else:
        class_shap = np.zeros(matrix.shape[1])

    # 3. Map SHAP values to feature names and sort by absolute contribution
    shap_features = []
    for name, val in zip(FEATURE_NAMES, class_shap, strict=False):
        shap_features.append({"feature_name": name, "shap_value": float(val)})

    # Sort descending by absolute contribution
    shap_features.sort(key=lambda x: abs(x["shap_value"]), reverse=True)
    top_3 = shap_features[:3]

    return TechniquePrediction(
        event_id=feature_vector.event_id,
        predicted_class=predicted_class,
        predicted_probability=prob,
        shap_top_features=top_3,
    )


def evaluate_classifier(
    model: lgb.LGBMClassifier, X_test: np.ndarray, y_test: np.ndarray
) -> dict[str, Any]:
    """
    Evaluate the model on a test set, returning precision/recall/F1 and confusion matrix.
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
