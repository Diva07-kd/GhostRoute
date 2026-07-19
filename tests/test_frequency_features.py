"""
Unit tests for build_frequency_features().

These tests construct an EntityProfileStore with known state and verify
that build_frequency_features() returns correct values — without ever
calling store.record_event() inside the function itself (pure reader).
"""

from __future__ import annotations

from datetime import UTC, datetime

from ghostroute.features.entity_profile import EntityProfileStore
from ghostroute.features.frequency_features import build_frequency_features
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def make_event(
    src: str,
    dst: str | None = None,
    ts_seconds: int = 1000,
    process_name: str | None = None,
    event_type: EventType = EventType.logon,
) -> CanonicalEvent:
    return CanonicalEvent(
        timestamp=datetime.fromtimestamp(ts_seconds, tz=UTC),
        source_type="lanl",
        src_entity=src,
        dst_entity=dst,
        process_name=process_name,
        event_type=event_type,
    )


class TestBuildFrequencyFeaturesEmptyStore:
    """Verify correct defaults when store has no prior history."""

    def test_pair_count_zero(self):
        store = EntityProfileStore()
        ev = make_event("U6", "C625")
        result = build_frequency_features(ev, store)
        assert result["src_dst_pair_prior_count"] == 0

    def test_pair_is_novel_true(self):
        store = EntityProfileStore()
        ev = make_event("U6", "C625")
        result = build_frequency_features(ev, store)
        assert result["src_dst_pair_is_novel"] is True

    def test_fanout_zero(self):
        store = EntityProfileStore()
        ev = make_event("U6", "C625")
        result = build_frequency_features(ev, store)
        assert result["dst_entity_fanout_for_src_entity"] == 0

    def test_event_type_count_zero(self):
        store = EntityProfileStore()
        ev = make_event("U6", event_type=EventType.logon)
        result = build_frequency_features(ev, store)
        assert result["event_type_prior_count_for_src_entity"] == 0

    def test_process_count_none_when_no_process(self):
        store = EntityProfileStore()
        ev = make_event("U6", process_name=None)
        result = build_frequency_features(ev, store)
        assert result["process_prior_count_for_src_entity"] is None

    def test_process_count_zero_when_process_present(self):
        store = EntityProfileStore()
        ev = make_event("U6", process_name="cmd.exe")
        result = build_frequency_features(ev, store)
        assert result["process_prior_count_for_src_entity"] == 0


class TestBuildFrequencyFeaturesWithHistory:
    """Verify correct reads when the store has prior history."""

    def test_pair_count_reflects_prior_records(self):
        store = EntityProfileStore()
        # Record 3 prior occurrences
        for i in range(3):
            store.record_event(make_event("U6", "C625", ts_seconds=1000 + i * 60))

        # Now read for the 4th occurrence
        ev4 = make_event("U6", "C625", ts_seconds=1180)
        result = build_frequency_features(ev4, store)
        assert result["src_dst_pair_prior_count"] == 3
        assert result["src_dst_pair_is_novel"] is False

    def test_pair_is_novel_false_after_one_prior(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", "C625"))
        ev2 = make_event("U6", "C625", ts_seconds=2000)
        result = build_frequency_features(ev2, store)
        assert result["src_dst_pair_is_novel"] is False

    def test_fanout_reflects_prior_distinct_dsts(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", "C625"))
        store.record_event(make_event("U6", "C810"))
        store.record_event(make_event("U6", "C625"))  # repeat — not counted again

        ev = make_event("U6", "C920", ts_seconds=2000)
        result = build_frequency_features(ev, store)
        # 2 distinct prior dsts: C625, C810
        assert result["dst_entity_fanout_for_src_entity"] == 2

    def test_event_type_count_reflects_prior(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", event_type=EventType.logon))
        store.record_event(make_event("U6", event_type=EventType.logon))

        ev3 = make_event("U6", event_type=EventType.logon, ts_seconds=2000)
        result = build_frequency_features(ev3, store)
        assert result["event_type_prior_count_for_src_entity"] == 2

    def test_process_count_reflects_prior(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", process_name="cmd.exe"))

        ev2 = make_event("U6", process_name="cmd.exe", ts_seconds=2000)
        result = build_frequency_features(ev2, store)
        assert result["process_prior_count_for_src_entity"] == 1


class TestBuildFrequencyFeaturesNoPropagation:
    """Verify that build_frequency_features does NOT call store.record_event."""

    def test_store_is_not_modified(self):
        """Calling build_frequency_features should leave the store unchanged."""
        store = EntityProfileStore()
        ev = make_event("U6", "C625")

        count_before = store.get_pair_count("U6", "C625")
        build_frequency_features(ev, store)
        count_after = store.get_pair_count("U6", "C625")

        assert count_before == count_after == 0, (
            "build_frequency_features must not call store.record_event(). "
            "The store was modified inside the function — that is a bug."
        )

    def test_repeated_calls_give_same_result(self):
        """Calling build_frequency_features twice for the same event + store
        must yield identical results (idempotent read)."""
        store = EntityProfileStore()
        store.record_event(make_event("U6", "C625"))

        ev = make_event("U6", "C625", ts_seconds=2000)
        r1 = build_frequency_features(ev, store)
        r2 = build_frequency_features(ev, store)

        assert r1 == r2
