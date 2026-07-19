"""
GhostRoute — Isolation Forest Anomaly Scorer Wrapper
======================================================
This module wraps scikit-learn's Isolation Forest model to score
FeatureVector records causally and identify behavioral outliers.
"""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import IsolationForest

from ghostroute.detection.schema import AnomalyScore
from ghostroute.features.feature_schema import FeatureVector

# Imputation constants for missing/None values
SECONDS_SINCE_LAST_SENTINEL = 1e9  # representing infinite/unknown timing gap
PROCESS_PRIOR_COUNT_SENTINEL = -1  # representing absence of process context


def build_training_matrix(feature_vectors: list[FeatureVector]) -> np.ndarray:
    """
    Select and order the numeric fields from a list of FeatureVector objects,
    applying the imputation strategy for Null/None values.

    The returned 2D numpy array has columns:
      0: hour_of_day
      1: day_of_week
      2: is_off_hours (as float 0.0/1.0)
      3: seconds_since_last_event_for_src_entity
      4: src_dst_pair_prior_count
      5: process_prior_count_for_src_entity
      6: dst_entity_fanout_for_src_entity
      7: event_type_prior_count_for_src_entity
    """
    matrix = []
    for fv in feature_vectors:
        row = [
            float(fv.hour_of_day),
            float(fv.day_of_week),
            1.0 if fv.is_off_hours else 0.0,
            (
                float(fv.seconds_since_last_event_for_src_entity)
                if fv.seconds_since_last_event_for_src_entity is not None
                else SECONDS_SINCE_LAST_SENTINEL
            ),
            float(fv.src_dst_pair_prior_count),
            (
                float(fv.process_prior_count_for_src_entity)
                if fv.process_prior_count_for_src_entity is not None
                else PROCESS_PRIOR_COUNT_SENTINEL
            ),
            float(fv.dst_entity_fanout_for_src_entity),
            float(fv.event_type_prior_count_for_src_entity),
        ]
        matrix.append(row)

    return np.array(matrix, dtype=np.float64)


def fit_isolation_forest(
    training_matrix: np.ndarray, contamination: float = 0.05
) -> IsolationForest:
    """
    Fit an IsolationForest model on the provided training matrix.

    Parameters
    ----------
    training_matrix: 2D numpy array of shape (n_samples, n_features)
    contamination: float (0.0 to 0.5), proportion of outliers in the dataset

    Returns
    -------
    Fitted IsolationForest instance.
    """
    model = IsolationForest(
        contamination=contamination,
        random_state=42,  # ensure deterministic training
        n_estimators=100,
    )
    model.fit(training_matrix)
    return model


def score_events(
    model: IsolationForest,
    feature_vectors: list[FeatureVector],
    threshold: float | None = None,
) -> list[AnomalyScore]:
    """
    Score a list of feature vectors using a fitted IsolationForest model.

    Parameters
    ----------
    model: fitted IsolationForest model
    feature_vectors: list of FeatureVector records to score
    threshold:
        anomaly threshold on raw_score (score_samples). Events with raw_score
        strictly less than threshold are flagged as anomalous. If None,
        defaults to the model's fitted offset_ value (which corresponds to
        the contamination rate specified during fit).

    Returns
    -------
    List of AnomalyScore records.
    """
    if not feature_vectors:
        return []

    matrix = build_training_matrix(feature_vectors)
    # raw_score returned by score_samples is the negative of the anomaly score
    # Lower values indicate more anomalous events.
    raw_scores = model.score_samples(matrix)

    # If threshold is not provided, use the model's fitted offset_ parameter
    # Events with decision_function < 0 are marked as anomalies, which matches
    # score_samples < offset_.
    actual_threshold = threshold if threshold is not None else float(model.offset_)

    anomaly_scores = []
    for fv, raw_score in zip(feature_vectors, raw_scores, strict=False):
        is_anomalous = bool(raw_score < actual_threshold)
        anomaly_scores.append(
            AnomalyScore(
                event_id=fv.event_id,
                raw_score=float(raw_score),
                is_anomalous=is_anomalous,
            )
        )

    return anomaly_scores
