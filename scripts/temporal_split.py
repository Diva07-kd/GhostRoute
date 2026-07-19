"""
GhostRoute — Temporal Split Utility
===================================
Provides causal, chronological train/test splitting to prevent lookahead
leakage during model evaluation.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghostroute.features.feature_schema import FeatureVector
    from ghostroute.schema.canonical_event import CanonicalEvent


def temporal_train_test_split(
    paired_data: list[tuple[CanonicalEvent, FeatureVector]],
    train_ratio: float = 0.8,
) -> tuple[
    list[tuple[CanonicalEvent, FeatureVector]],
    list[tuple[CanonicalEvent, FeatureVector]],
]:
    """
    Split the dataset chronologically into train and test splits based on
    the CanonicalEvent timestamp.

    Parameters
    ----------
    paired_data: list of tuples of (CanonicalEvent, FeatureVector)
    train_ratio: float between 0.0 and 1.0 (proportion of data for training)

    Returns
    -------
    tuple of (train_subset, test_subset).
    """
    if not (0.0 < train_ratio < 1.0):
        raise ValueError(f"train_ratio must be between 0.0 and 1.0, got {train_ratio}")

    if not paired_data:
        return [], []

    # Sort the paired data strictly by the canonical event's timestamp
    # (ascending order to preserve chronology)
    sorted_data = sorted(paired_data, key=lambda x: x[0].timestamp)

    # Chronological partition index
    split_idx = int(len(sorted_data) * train_ratio)

    train_subset = sorted_data[:split_idx]
    test_subset = sorted_data[split_idx:]

    return train_subset, test_subset
