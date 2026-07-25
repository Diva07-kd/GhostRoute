"""
Unit tests for the Isolation Forest anomaly scorer wrapper.

NOTE: These tests validate structural engineering mechanics, array formatting,
sentinel value imputation, and fit/score wrapper functionality using synthetic
data. They are NOT a measure of real-world empirical detection accuracy.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ghostroute.detection.anomaly.isolation_forest_model import (
    PROCESS_PRIOR_COUNT_SENTINEL,
    SECONDS_SINCE_LAST_SENTINEL,
    build_training_matrix,
    fit_isolation_forest,
    score_events,
)
from ghostroute.features.feature_schema import FeatureVector


def make_fv(
    event_id: str,
    seconds_since_last: float | None = 100.0,
    pair_count: int = 1,
    process_count: int | None = 1,
    fanout: int = 1,
) -> FeatureVector:
    return FeatureVector(
        event_id=event_id,
        timestamp=datetime.now(UTC),
        src_entity="U6",
        dst_entity="C625",
        event_type="logon",
        hour_of_day=9,
        day_of_week=4,
        is_off_hours=False,
        seconds_since_last_event_for_src_entity=seconds_since_last,
        src_dst_pair_prior_count=pair_count,
        src_dst_pair_is_novel=(pair_count == 0),
        process_prior_count_for_src_entity=process_count,
        dst_entity_fanout_for_src_entity=fanout,
        event_type_prior_count_for_src_entity=1,
    )


class TestIsolationForestModel:
    def test_build_training_matrix_sentinels(self) -> None:
        """Verify that None values are correctly mapped to their respective sentinel values."""
        fv_none = make_fv(
            event_id="evt-none",
            seconds_since_last=None,
            process_count=None,
        )
        matrix = build_training_matrix([fv_none])
        assert matrix.shape == (1, 60)
        assert matrix[0, 3] == SECONDS_SINCE_LAST_SENTINEL
        assert matrix[0, 5] == PROCESS_PRIOR_COUNT_SENTINEL

    def test_fit_and_score_outlier(self) -> None:
        """
        Verify the model fits and assigns lower scores to obvious outliers.
        """
        # Create normal background behaviour: low frequency, low fanout, low count
        background = [
            make_fv(f"normal-{i}", seconds_since_last=300.0, pair_count=2, fanout=2)
            for i in range(40)
        ]
        # Inject an outlier with massive fan-out and prior pair occurrences
        outlier = make_fv("outlier", seconds_since_last=1.0, pair_count=50, fanout=45)

        dataset = background + [outlier]
        matrix = build_training_matrix(dataset)

        # Fit model
        model = fit_isolation_forest(matrix, contamination=0.05)

        # Score events
        scores = score_events(model, dataset)
        assert len(scores) == 41

        # Retrieve scores
        normal_scores = [s.raw_score for s in scores[:-1]]
        outlier_score = scores[-1].raw_score

        # Outlier raw score should be lower than the average normal background score
        # (lower raw_score in sklearn score_samples is more anomalous)
        assert outlier_score < sum(normal_scores) / len(normal_scores)
        assert scores[-1].is_anomalous is True
