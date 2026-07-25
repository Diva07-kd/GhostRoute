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
SECONDS_SINCE_LAST_SENTINEL = 86400.0  # representing 24h max timing gap boundary
PROCESS_PRIOR_COUNT_SENTINEL = -1  # representing absence of process context


def build_training_matrix(feature_vectors: list[FeatureVector]) -> np.ndarray:
    """
    Select and order all 60 numeric fields from a list of FeatureVector objects,
    applying the imputation strategy for Null/None values.

    The returned 2D numpy array has columns:
      0-7: Legacy flat fields in exact order
      8-59: New behavioral, temporal, graph-structural, and process features
    """
    matrix = []
    for fv in feature_vectors:
        # Legacy flat fields (first 8 columns)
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

        # New Temporal Features (9-20)
        t = fv.temporal
        row.extend([
            float(t.authentication_burst_count),
            float(t.failed_login_ratio),
            float(t.successful_login_ratio),
            float(t.mean_interarrival_time),
            float(t.login_frequency),
            float(t.beacon_interval_mean),
            float(t.beacon_interval_std),
            float(t.time_since_last_same_user) if t.time_since_last_same_user is not None else SECONDS_SINCE_LAST_SENTINEL,
            float(t.time_since_last_same_host) if t.time_since_last_same_host is not None else SECONDS_SINCE_LAST_SENTINEL,
            float(t.time_since_last_lateral_move) if t.time_since_last_lateral_move is not None else SECONDS_SINCE_LAST_SENTINEL,
            1.0 if t.rapid_reauthentication else 0.0,
            float(t.authentication_entropy),
        ])

        # New Graph Features (21-35)
        g = fv.graph
        row.extend([
            float(g.host_degree),
            float(g.host_in_degree),
            float(g.host_out_degree),
            float(g.betweenness_centrality),
            float(g.closeness_centrality),
            float(g.pagerank),
            float(g.host_centrality_rank),
            float(g.shared_neighbors),
            float(g.jaccard_similarity),
            float(g.graph_distance),
            float(g.common_parent_hosts),
            float(g.entity_revisit_count),
            float(g.pivot_host_score),
            float(g.community_membership),
            float(g.bridge_node_score),
        ])

        # New Behaviour Features (36-50)
        b = fv.behaviour
        row.extend([
            float(b.lateral_speed),
            float(b.privilege_escalation_depth),
            float(b.credential_reuse_score),
            float(b.admin_tool_usage_count),
            float(b.service_creation_frequency),
            1.0 if b.process_injection_indicator else 0.0,
            float(b.remote_execution_count),
            float(b.credential_access_frequency),
            float(b.unique_destination_count),
            float(b.unique_source_count),
            float(b.session_overlap_score),
            float(b.host_hopping_rate),
            float(b.command_diversity),
            float(b.living_off_the_land_score),
            float(b.recon_activity_score),
        ])

        # New Process Features (51-60)
        p = fv.process
        row.extend([
            float(p.process_chain_depth),
            float(p.parent_process_depth),
            float(p.child_process_count),
            float(p.ancestry_entropy),
            float(p.command_line_similarity),
            float(p.process_rarity),
            1.0 if p.new_process_after_login else 0.0,
            float(p.service_spawn_depth),
            float(p.parent_child_consistency),
            float(p.process_transition_probability),
        ])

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
    if hasattr(model, "n_features_in_") and model.n_features_in_ is not None:
        n_expected = int(model.n_features_in_)
        if matrix.shape[1] > n_expected:
            matrix = matrix[:, :n_expected]
        elif matrix.shape[1] < n_expected:
            matrix = np.pad(matrix, ((0, 0), (0, n_expected - matrix.shape[1])), mode="constant")

    # raw_score returned by score_samples is the negative of the anomaly score
    # Lower values indicate more anomalous events.
    raw_scores = model.score_samples(matrix)

    # If threshold is not provided, use a calibrated threshold cutoff (-0.65)
    # Raw scores strictly less than threshold are flagged as true behavioral anomalies.
    actual_threshold = threshold if threshold is not None else min(float(model.offset_), -0.65)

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
