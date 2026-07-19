"""
LEAKAGE REGRESSION TEST — test_no_lookahead_leakage.py
========================================================

This test MUST be part of every CI run. It is not optional or manual.

PURPOSE
-------
Explicitly prove that featurize_file() does not use future information when
computing features for an earlier event. This is the "no lookahead" invariant:

    feature(event at time T) must only reflect events with timestamp < T

If this test fails, it means the implementation is computing features over
the whole dataset (before or after sorting) rather than using per-event
causal state. That is a data leakage bug that would silently corrupt all
model evaluation metrics in Phase 3.

WHAT A LEAKAGE BUG LOOKS LIKE
------------------------------
Broken implementation (pre-aggregates over whole file):
    pair_counts = Counter((e.src, e.dst) for e in all_events)  # WRONG
    for event in sorted_events:
        fv.src_dst_pair_prior_count = pair_counts[(src, dst)]   # WRONG: includes future

Correct implementation (maintains running causal state):
    store = EntityProfileStore()
    for event in sorted_events:
        fv.src_dst_pair_prior_count = store.get_pair_count(...)  # read before
        store.record_event(event)                                 # write after

HOW THIS TEST CATCHES LEAKAGE
------------------------------
We construct a file where:
  - The FIRST event of a (src, dst) pair has a LOW expected count (0).
  - The same pair recurs MANY times LATER in the file.
If a leaky implementation ran, the first event would show a HIGH count
(reflecting all later occurrences). The assertions below expect the LOW count.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from ghostroute.features.feature_schema import FeatureVector
from ghostroute.features.featurize import featurize_file
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def utc(year: int, month: int, day: int, hour: int, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=UTC)


def write_canonical_jsonl(events: list[CanonicalEvent], path: Path) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for e in events:
            fh.write(e.to_jsonl_line() + "\n")


def read_feature_jsonl(path: Path) -> list[FeatureVector]:
    fvs = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                fvs.append(FeatureVector.from_jsonl_line(line))
    return fvs


def make_event(
    src: str,
    dst: str | None,
    ts: datetime,
    event_type: EventType = EventType.logon,
) -> CanonicalEvent:
    return CanonicalEvent(
        timestamp=ts,
        source_type="lanl",
        src_entity=src,
        dst_entity=dst,
        event_type=event_type,
    )


# ---------------------------------------------------------------------------
# Core leakage scenario
# ---------------------------------------------------------------------------


class TestNoLookaheadLeakage:
    """
    Synthetic sequence for U6@DOM1 → C625 and U6@DOM1 → C810:

        t=100  U6 → C625  (1st occurrence of this pair)
        t=200  U6 → C810  (1st occurrence, new destination)
        t=300  U6 → C625  (2nd occurrence)
        t=400  U6 → C625  (3rd occurrence)
        t=500  U6 → C920  (1st occurrence, another new destination)
        t=600  U6 → C625  (4th occurrence)
        t=700  U6 → C625  (5th occurrence)

    Causal feature values MUST be:
        t=100: pair_count(U6, C625) = 0  (never seen before)
        t=200: pair_count(U6, C810) = 0  (never seen before)
        t=300: pair_count(U6, C625) = 1  (seen once at t=100)
        t=400: pair_count(U6, C625) = 2  (seen at t=100, t=300)
        t=500: pair_count(U6, C920) = 0  (never seen before)
        t=600: pair_count(U6, C625) = 3  (seen at t=100, 300, 400)
        t=700: pair_count(U6, C625) = 4  (seen at t=100, 300, 400, 600)

    A leaky implementation would give pair_count=5 at t=100 (all occurrences).
    """

    @pytest.fixture
    def scenario_events(self) -> list[CanonicalEvent]:
        return [
            make_event("U6", "C625", utc(2024, 1, 1, 0, 1)),  # t=100 (minute 1)
            make_event("U6", "C810", utc(2024, 1, 1, 0, 2)),  # t=200
            make_event("U6", "C625", utc(2024, 1, 1, 0, 3)),  # t=300
            make_event("U6", "C625", utc(2024, 1, 1, 0, 4)),  # t=400
            make_event("U6", "C920", utc(2024, 1, 1, 0, 5)),  # t=500
            make_event("U6", "C625", utc(2024, 1, 1, 0, 6)),  # t=600
            make_event("U6", "C625", utc(2024, 1, 1, 0, 7)),  # t=700
        ]

    @pytest.fixture
    def feature_vectors(self, scenario_events, tmp_path) -> list[FeatureVector]:
        in_path = tmp_path / "canonical.jsonl"
        out_path = tmp_path / "features.jsonl"
        write_canonical_jsonl(scenario_events, in_path)
        featurize_file(in_path, out_path)
        return read_feature_jsonl(out_path)

    def test_total_feature_vectors_match_events(self, feature_vectors):
        assert len(feature_vectors) == 7

    def test_first_occurrence_pair_count_is_zero(self, feature_vectors):
        """
        The first time U6→C625 appears (t=100), its prior count MUST be 0.

        If this fails with count=5 (or any positive value), the pipeline is
        computing counts over the whole file — LOOKAHEAD LEAKAGE DETECTED.
        """
        fv_t100 = feature_vectors[0]
        assert fv_t100.src_dst_pair_prior_count == 0, (
            f"LEAKAGE: first occurrence of U6→C625 shows prior_count="
            f"{fv_t100.src_dst_pair_prior_count}, expected 0. "
            "The featurizer is reading future events into early feature values."
        )

    def test_first_occurrence_is_novel(self, feature_vectors):
        fv_t100 = feature_vectors[0]
        assert fv_t100.src_dst_pair_is_novel is True, (
            f"LEAKAGE: first occurrence of U6→C625 is not marked as novel. "
            f"src_dst_pair_is_novel={fv_t100.src_dst_pair_is_novel}"
        )

    def test_second_occurrence_count_is_one(self, feature_vectors):
        """t=300: 3rd event, 2nd time U6→C625. Prior count must be 1."""
        fv_t300 = feature_vectors[2]  # index 2 in sorted order
        assert fv_t300.src_dst_pair_prior_count == 1, (
            f"LEAKAGE: 2nd occurrence of U6→C625 at t=300 shows "
            f"prior_count={fv_t300.src_dst_pair_prior_count}, expected 1."
        )

    def test_third_occurrence_count_is_two(self, feature_vectors):
        """t=400: prior count must be 2 (seen at t=100, t=300)."""
        fv_t400 = feature_vectors[3]
        assert fv_t400.src_dst_pair_prior_count == 2, (
            f"LEAKAGE: 3rd occurrence shows prior_count="
            f"{fv_t400.src_dst_pair_prior_count}, expected 2."
        )

    def test_new_pair_at_t500_is_novel(self, feature_vectors):
        """t=500: U6→C920 first occurrence, must be novel even though U6 is known."""
        fv_t500 = feature_vectors[4]
        assert fv_t500.src_dst_pair_prior_count == 0
        assert fv_t500.src_dst_pair_is_novel is True

    def test_fourth_occurrence_count_is_three(self, feature_vectors):
        """t=600: prior count must be 3."""
        fv_t600 = feature_vectors[5]
        assert fv_t600.src_dst_pair_prior_count == 3

    def test_fifth_occurrence_count_is_four(self, feature_vectors):
        """t=700: prior count must be 4."""
        fv_t700 = feature_vectors[6]
        assert fv_t700.src_dst_pair_prior_count == 4

    def test_fanout_grows_causally(self, feature_vectors):
        """
        Fan-out values must reflect only PRIOR distinct destinations.

            t=100 (1st): fanout=0 (no prior dsts)
            t=200 (2nd): fanout=1 (C625 seen at t=100)
            t=300 (3rd): fanout=2 (C625, C810 seen)
            t=400 (4th): fanout=2 (C625, C810 still — C920 not yet)
            t=500 (5th): fanout=2 (C625, C810 still)
            t=600 (6th): fanout=3 (C625, C810, C920)
            t=700 (7th): fanout=3 (same)
        """
        expected_fanouts = [0, 1, 2, 2, 2, 3, 3]
        actual_fanouts = [fv.dst_entity_fanout_for_src_entity for fv in feature_vectors]
        assert actual_fanouts == expected_fanouts, (
            f"LEAKAGE in fanout: expected {expected_fanouts}, got {actual_fanouts}. "
            "Fan-out is reflecting future destinations."
        )

    def test_event_type_count_grows_causally(self, feature_vectors):
        """All 7 events are 'logon'. Counts must be [0,1,2,3,4,5,6]."""
        expected = list(range(7))
        actual = [fv.event_type_prior_count_for_src_entity for fv in feature_vectors]
        assert (
            actual == expected
        ), f"LEAKAGE in event_type_count: expected {expected}, got {actual}."

    def test_seconds_since_last_none_for_first(self, feature_vectors):
        """First event for this entity must have None timing (no prior history)."""
        assert feature_vectors[0].seconds_since_last_event_for_src_entity is None

    def test_seconds_since_last_positive_for_subsequent(self, feature_vectors):
        """Subsequent events must have positive timings (60s apart = 60.0s)."""
        for fv in feature_vectors[1:]:
            assert fv.seconds_since_last_event_for_src_entity is not None
            assert fv.seconds_since_last_event_for_src_entity == pytest.approx(60.0)


class TestLeakageWithOutOfOrderInput:
    """
    Verify that the pipeline correctly sorts UNSORTED input.

    The events are written to the file in REVERSE order but must be
    featurized in ascending timestamp order. If the pipeline skips sorting,
    the causal state will be computed in the wrong order and feature values
    will be wrong.
    """

    def test_unsorted_input_produces_same_features_as_sorted(self, tmp_path):
        events_in_order = [
            make_event("U9", "C111", utc(2024, 1, 1, 0, 1)),
            make_event("U9", "C111", utc(2024, 1, 1, 0, 2)),
            make_event("U9", "C111", utc(2024, 1, 1, 0, 3)),
        ]

        # Write in REVERSE order (simulating out-of-order input)
        in_reversed = tmp_path / "reversed.jsonl"
        write_canonical_jsonl(list(reversed(events_in_order)), in_reversed)

        # Also write in FORWARD order for comparison
        in_sorted = tmp_path / "sorted.jsonl"
        write_canonical_jsonl(events_in_order, in_sorted)

        out_reversed = tmp_path / "features_reversed.jsonl"
        out_sorted = tmp_path / "features_sorted.jsonl"

        featurize_file(in_reversed, out_reversed)
        featurize_file(in_sorted, out_sorted)

        fvs_reversed = read_feature_jsonl(out_reversed)
        fvs_sorted = read_feature_jsonl(out_sorted)

        # Both outputs must have the same pair counts (sorted by timestamp)
        r_counts = [fv.src_dst_pair_prior_count for fv in fvs_reversed]
        s_counts = [fv.src_dst_pair_prior_count for fv in fvs_sorted]
        assert r_counts == s_counts == [0, 1, 2], (
            f"Out-of-order input produced different counts: "
            f"reversed={r_counts}, sorted={s_counts}. "
            "Pipeline is not sorting before featurizing."
        )
