"""
GhostRoute — Campaign Continuity Pair Generator
================================================
This module compiles event pairs (E_A, E_B) and computes relationship-based
transition features. It implements trace-labeling to determine if events
belong to the same attack chain.
"""

from __future__ import annotations

import numpy as np

from ghostroute.detection.anomaly.isolation_forest_model import build_training_matrix
from ghostroute.features.feature_schema import FeatureVector
from ghostroute.schema.canonical_event import CanonicalEvent

# Imputation constants
SECONDS_SINCE_LAST_SENTINEL = 1e9
PROCESS_PRIOR_COUNT_SENTINEL = -1


def build_pair_features(fv_a: FeatureVector, fv_b: FeatureVector) -> np.ndarray:
    """
    Build a 20-dimensional feature vector for a pair of events (E_A, E_B):
      - Columns 0-7: fv_a features
      - Columns 8-15: fv_b features
      - Column 16: time_gap_seconds (B.timestamp - A.timestamp)
      - Column 17: is_lateral_step (A.dst_entity == B.src_entity)
      - Column 18: same_actor (A.src_entity == B.src_entity)
      - Column 19: same_dst (A.dst_entity == B.dst_entity)
    """
    row_a = build_training_matrix([fv_a])[0]
    row_b = build_training_matrix([fv_b])[0]

    # Compute gap
    gap = (fv_b.timestamp - fv_a.timestamp).total_seconds()

    # Relational indicators
    is_lateral = 1.0 if (fv_a.dst_entity is not None and fv_a.dst_entity == fv_b.src_entity) else 0.0
    same_actor = 1.0 if fv_a.src_entity == fv_b.src_entity else 0.0
    same_dst = 1.0 if (fv_a.dst_entity is not None and fv_a.dst_entity == fv_b.dst_entity) else 0.0

    pair_feat = np.array([gap, is_lateral, same_actor, same_dst], dtype=np.float64)
    return np.concatenate([row_a, row_b, pair_feat])


def label_attack_chains(events: list[CanonicalEvent], time_window_seconds: float = 14400.0) -> set[str]:
    """
    Identify all events belonging to the ground truth attack campaign.
    """
    return {
        event.event_id for event in events
        if (event.technique_label is not None and event.technique_label != "benign")
        or event.extra.get("is_malicious") is True
    }


def generate_pairs(
    events: list[CanonicalEvent],
    fvs: list[FeatureVector],
    max_gap_seconds: float = 14400.0,
) -> list[tuple[FeatureVector, FeatureVector, float]]:
    """
    Generate valid candidate pairs (fv_A, fv_B) and their campaign target label:
      - B occurs after A, and gap <= max_gap_seconds
      - A and B share at least one entity
      - Label is 1.0 only if the ordered transition (A -> B) exists in the ground-truth
        attack path/sequence, and 0.0 otherwise.
    """
    # Map event_id to feature vector
    fv_map = {fv.event_id: fv for fv in fvs}

    # Establish the ground-truth route transitions using RouteAnnotator
    from ghostroute.reconstruction.route_annotation import RouteAnnotator
    ground_truth_transitions = set()
    routes = RouteAnnotator.annotate_ground_truth_routes(events, "default")
    for r in routes:
        for idx in range(len(r.hops) - 1):
            ground_truth_transitions.add((r.hops[idx].event_id, r.hops[idx + 1].event_id))

    # Sort events chronologically
    sorted_events = sorted([e for e in events if e.event_id in fv_map], key=lambda e: e.timestamp)

    pairs = []
    n = len(sorted_events)

    for i in range(n):
        event_a = sorted_events[i]
        fv_a = fv_map[event_a.event_id]

        for j in range(i + 1, n):
            event_b = sorted_events[j]
            gap = (event_b.timestamp - event_a.timestamp).total_seconds()

            if gap > max_gap_seconds:
                break

            # Filter candidate transitions: must share at least one entity
            shares_entity = (
                event_a.src_entity == event_b.src_entity
                or (event_a.dst_entity is not None and event_a.dst_entity == event_b.src_entity)
                or (event_a.dst_entity is not None and event_a.dst_entity == event_b.dst_entity)
                or (event_a.src_entity == event_b.dst_entity)
            )
            if not shares_entity:
                continue

            fv_b = fv_map[event_b.event_id]

            # Label positive ONLY if the transition is a ground-truth attack sequence link
            label = 1.0 if (event_a.event_id, event_b.event_id) in ground_truth_transitions else 0.0
            pairs.append((fv_a, fv_b, label))

    return pairs
