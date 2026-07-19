"""
Unit tests for EntityProfileStore.

These are the most important unit tests in Phase 2 — this is where
lookahead-leakage bugs hide. Tests verify:

  1. First-event-for-entity gives correct defaults (0 counts, None timing).
  2. Repeated calls increment correctly after record_event().
  3. READ-BEFORE-WRITE: reading before recording does NOT include current event.
  4. (src, dst) pair counting with None dst.
  5. Process count: None when process_name is None.
  6. Fanout: only distinct dsts, None dst excluded.
  7. event_type counting scoped to entity.
  8. Seconds-since-last: None for first, positive for second+.
  9. Multiple entities are tracked independently.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from ghostroute.features.entity_profile import EntityProfileStore
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_event(
    src: str,
    dst: str | None = None,
    ts_seconds: int = 1000,
    process_name: str | None = None,
    event_type: EventType = EventType.logon,
) -> CanonicalEvent:
    """Build a minimal CanonicalEvent for testing the store."""
    return CanonicalEvent(
        timestamp=datetime.fromtimestamp(ts_seconds, tz=UTC),
        source_type="lanl",
        src_entity=src,
        dst_entity=dst,
        process_name=process_name,
        event_type=event_type,
    )


# ---------------------------------------------------------------------------
# Pair counting
# ---------------------------------------------------------------------------


class TestPairCounting:
    def test_pair_count_zero_before_first_event(self):
        store = EntityProfileStore()
        assert store.get_pair_count("U6", "C625") == 0

    def test_pair_is_novel_before_first_event(self):
        store = EntityProfileStore()
        assert store.get_pair_is_novel("U6", "C625") is True

    def test_pair_count_after_record(self):
        store = EntityProfileStore()
        ev = make_event("U6", "C625")
        # READ before write (correct pattern)
        assert store.get_pair_count("U6", "C625") == 0
        store.record_event(ev)
        # Now reading reflects the recorded event
        assert store.get_pair_count("U6", "C625") == 1

    def test_pair_is_novel_false_after_record(self):
        store = EntityProfileStore()
        ev = make_event("U6", "C625")
        store.record_event(ev)
        assert store.get_pair_is_novel("U6", "C625") is False

    def test_pair_count_increments_correctly(self):
        store = EntityProfileStore()
        for i in range(5):
            ev = make_event("U6", "C625", ts_seconds=1000 + i * 60)
            # Read BEFORE write
            count_before = store.get_pair_count("U6", "C625")
            assert count_before == i
            store.record_event(ev)

    def test_pair_count_with_none_dst(self):
        """Local events (no dst_entity) should be counted separately from dst=None default."""
        store = EntityProfileStore()
        ev = make_event("U6", dst=None)
        assert store.get_pair_count("U6", None) == 0
        store.record_event(ev)
        assert store.get_pair_count("U6", None) == 1

    def test_different_pairs_tracked_independently(self):
        store = EntityProfileStore()
        ev1 = make_event("U6", "C625", ts_seconds=1000)
        ev2 = make_event("U6", "C810", ts_seconds=1001)

        store.record_event(ev1)
        store.record_event(ev2)

        assert store.get_pair_count("U6", "C625") == 1
        assert store.get_pair_count("U6", "C810") == 1
        assert store.get_pair_count("U6", "C920") == 0  # never seen

    def test_different_sources_tracked_independently(self):
        store = EntityProfileStore()
        ev1 = make_event("U6", "C625")
        make_event("U7", "C625")

        store.record_event(ev1)

        assert store.get_pair_count("U6", "C625") == 1
        assert store.get_pair_count("U7", "C625") == 0  # different src


# ---------------------------------------------------------------------------
# Fan-out counting
# ---------------------------------------------------------------------------


class TestFanout:
    def test_fanout_zero_before_any_event(self):
        store = EntityProfileStore()
        assert store.get_dst_fanout("U6") == 0

    def test_fanout_excludes_none_dst(self):
        """Local events (None dst) must not inflate the fanout count."""
        store = EntityProfileStore()
        ev = make_event("U6", dst=None)
        store.record_event(ev)
        assert store.get_dst_fanout("U6") == 0

    def test_fanout_increments_with_new_destination(self):
        store = EntityProfileStore()
        for i, dst in enumerate(["C625", "C810", "C920"], start=1):
            ev = make_event("U6", dst, ts_seconds=1000 + i * 60)
            fanout_before = store.get_dst_fanout("U6")
            assert fanout_before == i - 1
            store.record_event(ev)

        assert store.get_dst_fanout("U6") == 3

    def test_fanout_does_not_double_count_repeated_dst(self):
        """Visiting the same dst multiple times should only count it once."""
        store = EntityProfileStore()
        for i in range(5):
            ev = make_event("U6", "C625", ts_seconds=1000 + i * 60)
            store.record_event(ev)

        assert store.get_dst_fanout("U6") == 1

    def test_fanout_independent_per_entity(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", "C625"))
        store.record_event(make_event("U6", "C810"))
        store.record_event(make_event("U7", "C999"))

        assert store.get_dst_fanout("U6") == 2
        assert store.get_dst_fanout("U7") == 1
        assert store.get_dst_fanout("U8") == 0


# ---------------------------------------------------------------------------
# Process counting
# ---------------------------------------------------------------------------


class TestProcessCounting:
    def test_process_count_none_when_no_process(self):
        """Must return None (not 0) when process_name is absent."""
        store = EntityProfileStore()
        assert store.get_process_count("U6", None) is None

    def test_process_count_zero_for_unseen_process(self):
        store = EntityProfileStore()
        assert store.get_process_count("U6", "cmd.exe") == 0

    def test_process_count_increments(self):
        store = EntityProfileStore()
        for i in range(3):
            ev = make_event("U6", process_name="cmd.exe", ts_seconds=1000 + i * 60)
            count = store.get_process_count("U6", "cmd.exe")
            assert count == i
            store.record_event(ev)

    def test_different_processes_tracked_separately(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", process_name="cmd.exe"))
        store.record_event(make_event("U6", process_name="powershell.exe"))

        assert store.get_process_count("U6", "cmd.exe") == 1
        assert store.get_process_count("U6", "powershell.exe") == 1
        assert store.get_process_count("U6", "psexec.exe") == 0

    def test_event_without_process_does_not_affect_process_count(self):
        """Recording an event with no process_name must not increment any process counter."""
        store = EntityProfileStore()
        ev = make_event("U6", process_name=None)
        store.record_event(ev)
        assert store.get_process_count("U6", "cmd.exe") == 0


# ---------------------------------------------------------------------------
# Event-type counting
# ---------------------------------------------------------------------------


class TestEventTypeCounting:
    def test_event_type_count_zero_before_first(self):
        store = EntityProfileStore()
        assert store.get_event_type_count("U6", "logon") == 0

    def test_event_type_count_increments(self):
        store = EntityProfileStore()
        for i in range(4):
            ev = make_event("U6", event_type=EventType.logon, ts_seconds=1000 + i * 60)
            count = store.get_event_type_count("U6", "logon")
            assert count == i
            store.record_event(ev)

    def test_different_event_types_tracked_separately(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", event_type=EventType.logon))
        store.record_event(make_event("U6", event_type=EventType.process_create))

        assert store.get_event_type_count("U6", "logon") == 1
        assert store.get_event_type_count("U6", "process_create") == 1
        assert store.get_event_type_count("U6", "kerberos_auth") == 0

    def test_event_type_scoped_per_entity(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", event_type=EventType.logon))

        assert store.get_event_type_count("U6", "logon") == 1
        assert store.get_event_type_count("U7", "logon") == 0


# ---------------------------------------------------------------------------
# Timing
# ---------------------------------------------------------------------------


class TestTiming:
    def test_seconds_since_none_for_first_event(self):
        store = EntityProfileStore()
        ts = datetime(2024, 3, 15, 9, 0, 0, tzinfo=UTC)
        assert store.get_seconds_since_last("U6", ts) is None

    def test_seconds_since_correct_after_one_event(self):
        store = EntityProfileStore()
        ts1 = datetime(2024, 3, 15, 9, 0, 0, tzinfo=UTC)
        ts2 = ts1 + timedelta(seconds=300)
        ev1 = make_event("U6", ts_seconds=int(ts1.timestamp()))
        store.record_event(ev1)
        result = store.get_seconds_since_last("U6", ts2)
        assert result == pytest.approx(300.0)

    def test_seconds_since_updates_with_each_event(self):
        store = EntityProfileStore()
        ts_base = datetime(2024, 3, 15, 9, 0, 0, tzinfo=UTC)

        ev1 = make_event("U6", ts_seconds=int(ts_base.timestamp()))
        store.record_event(ev1)

        ts2 = ts_base + timedelta(seconds=120)
        ev2 = make_event("U6", ts_seconds=int(ts2.timestamp()))
        assert store.get_seconds_since_last("U6", ts2) == pytest.approx(120.0)
        store.record_event(ev2)

        ts3 = ts2 + timedelta(seconds=60)
        assert store.get_seconds_since_last("U6", ts3) == pytest.approx(60.0)

    def test_seconds_since_independent_per_entity(self):
        store = EntityProfileStore()
        ts1 = datetime(2024, 3, 15, 9, 0, 0, tzinfo=UTC)
        ts2 = ts1 + timedelta(seconds=500)

        store.record_event(make_event("U6", ts_seconds=int(ts1.timestamp())))

        # U7 has never been seen — should still return None
        assert store.get_seconds_since_last("U7", ts2) is None
        # U6 has been seen — should return correct delta
        assert store.get_seconds_since_last("U6", ts2) == pytest.approx(500.0)


# ---------------------------------------------------------------------------
# Repr and inspection helpers
# ---------------------------------------------------------------------------


class TestInspection:
    def test_entity_count_zero_initially(self):
        store = EntityProfileStore()
        assert store.entity_count == 0

    def test_entity_count_grows(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", "C625"))
        store.record_event(make_event("U7", "C625"))
        assert store.entity_count == 2

    def test_total_pairs_seen(self):
        store = EntityProfileStore()
        store.record_event(make_event("U6", "C625"))
        store.record_event(make_event("U6", "C810"))
        store.record_event(make_event("U6", "C625"))  # repeat
        assert store.total_pairs_seen == 3

    def test_repr(self):
        store = EntityProfileStore()
        r = repr(store)
        assert "EntityProfileStore" in r
        assert "entities=0" in r
