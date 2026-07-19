"""
Unit tests for chronological temporal train/test split.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from scripts.temporal_split import temporal_train_test_split

from ghostroute.features.feature_schema import FeatureVector
from ghostroute.schema.canonical_event import CanonicalEvent


def make_event_fv(ts_sec: int) -> tuple[CanonicalEvent, FeatureVector]:
    ts = datetime.fromtimestamp(ts_sec, tz=UTC)
    event = CanonicalEvent(
        event_id=f"evt-{ts_sec}",
        timestamp=ts,
        source_type="lanl",
        src_entity="U6",
        event_type="logon",
    )
    fv = FeatureVector(
        event_id=f"evt-{ts_sec}",
        timestamp=ts,
        src_entity="U6",
        event_type="logon",
        hour_of_day=ts.hour,
        day_of_week=ts.weekday(),
        is_off_hours=False,
        src_dst_pair_prior_count=0,
        src_dst_pair_is_novel=True,
        dst_entity_fanout_for_src_entity=0,
        event_type_prior_count_for_src_entity=0,
    )
    return event, fv


class TestTemporalSplit:
    def test_chronological_split_ordering(self) -> None:
        """Verify that splits are partitioned strictly by chronological timestamp."""
        # Create timestamps: 100, 200, 300, 400, 500
        data = [make_event_fv(ts) for ts in [300, 100, 500, 200, 400]]  # purposefully unsorted

        # Split 80% (first 4 items of sorted list [100, 200, 300, 400], last 1 item [500])
        train, test = temporal_train_test_split(data, train_ratio=0.8)

        assert len(train) == 4
        assert len(test) == 1

        # Check train timestamps are sorted and strictly older than test timestamps
        train_times = [item[0].timestamp for item in train]
        test_times = [item[0].timestamp for item in test]

        assert train_times == sorted(train_times)
        assert all(t < test_times[0] for t in train_times)

        # Check actual values are correct
        assert train[0][0].event_id == "evt-100"
        assert train[1][0].event_id == "evt-200"
        assert train[2][0].event_id == "evt-300"
        assert train[3][0].event_id == "evt-400"
        assert test[0][0].event_id == "evt-500"

    def test_empty_split(self) -> None:
        """Empty input yields empty splits."""
        train, test = temporal_train_test_split([], train_ratio=0.5)
        assert train == []
        assert test == []

    def test_ratio_bounds(self) -> None:
        """Invalid split ratios raise ValueError."""
        data = [make_event_fv(100)]
        with pytest.raises(ValueError):
            temporal_train_test_split(data, train_ratio=0.0)
        with pytest.raises(ValueError):
            temporal_train_test_split(data, train_ratio=1.0)
