"""
GhostRoute — Entity Profile Store (Phase 2)
=============================================
`EntityProfileStore` maintains per-entity running state for causal feature
computation. It is the heart of the leakage-safety guarantee.

THE READ-BEFORE-WRITE CONTRACT
-------------------------------
For any event E being featurized, the pipeline MUST call:

    1. features = store.get_*(...)   ← read BEFORE recording E
    2. store.record_event(E)         ← write AFTER reading

This ensures the feature values for E reflect only the history that existed
at the instant E occurred — never E's own occurrence, never any later event.

This class does NOT enforce timestamp ordering internally. It trusts the
caller (featurize.py) to feed it events in ascending timestamp order.
Feeding out-of-order events will silently produce wrong feature values —
there is no exception raised, because defensive sorting here would mask bugs
in the featurize layer. The featurize layer is responsible for sorting.

TESTING THIS CONTRACT
---------------------
`tests/test_no_lookahead_leakage.py` contains a regression test that will
fail if this contract is violated by any future "optimisation" that
pre-aggregates over the whole dataset.

SCOPE ISOLATION
---------------
Each `EntityProfileStore` instance is scoped to ONE featurize_file() call.
Never share a single store instance across multiple files or source types.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class EntityProfileStore:
    """
    In-memory, causal running state for per-entity behavioural features.

    All state is keyed by entity identifier strings (src_entity).
    No I/O, no external dependencies, no datetime parsing — pure counting.

    Usage
    -----
    ::

        store = EntityProfileStore()

        for event in sorted_events:
            # 1. READ (before recording the current event)
            count = store.get_pair_count(event.src_entity, event.dst_entity)
            fanout = store.get_dst_fanout(event.src_entity)
            # ... build FeatureVector ...

            # 2. WRITE (after reading — order is mandatory)
            store.record_event(event)
    """

    def __init__(self) -> None:
        # (src_entity, dst_entity) → count of prior occurrences
        # dst_entity may be None (local events with no destination)
        self._pair_counts: dict[tuple[str, str | None], int] = defaultdict(int)

        # (src_entity, process_name) → count of prior occurrences
        self._process_counts: dict[tuple[str, str], int] = defaultdict(int)

        # (src_entity, event_type_value) → count of prior occurrences
        # store event_type.value (str) rather than the enum to avoid import coupling
        self._event_type_counts: dict[tuple[str, str], int] = defaultdict(int)

        # src_entity → UTC datetime of its most recently recorded event
        self._entity_last_seen: dict[str, datetime] = {}

        # src_entity → set of distinct dst_entities seen in prior events
        # None dst_entity is excluded from fanout (no destination = no lateral reach)
        self._entity_dst_seen: dict[str, set[str]] = defaultdict(set)

    # ------------------------------------------------------------------
    # READ methods — call these BEFORE record_event()
    # ------------------------------------------------------------------

    def get_pair_count(self, src: str, dst: str | None) -> int:
        """
        Return how many times (src, dst) occurred BEFORE the current event.

        Parameters
        ----------
        src: source entity identifier
        dst: destination entity identifier, or None for local events

        Returns
        -------
        int — 0 if never seen before (pair is novel)
        """
        return self._pair_counts[(src, dst)]

    def get_pair_is_novel(self, src: str, dst: str | None) -> bool:
        """True if this (src, dst) pair has never been seen before this event."""
        return self._pair_counts[(src, dst)] == 0

    def get_process_count(self, src: str, process_name: str | None) -> int | None:
        """
        Return how many times src_entity has run process_name before this event.

        Returns None if process_name is None (the source event lacked process context).
        Returning None is correct — a zero would falsely imply the process was seen
        before but with zero occurrences, which is meaningless.
        """
        if process_name is None:
            return None
        return self._process_counts[(src, process_name)]

    def get_dst_fanout(self, src: str) -> int:
        """
        Return the count of DISTINCT destination entities src has reached
        in its prior history.

        Returns 0 for an entity that has never connected to any destination,
        or that has only produced local (no dst_entity) events.
        """
        return len(self._entity_dst_seen[src])

    def get_event_type_count(self, src: str, event_type_value: str) -> int:
        """
        Return how many times this event_type has occurred for src before this event.

        Parameters
        ----------
        event_type_value: the string value of an EventType enum member
                          (e.g. "logon", "process_create")
        """
        return self._event_type_counts[(src, event_type_value)]

    def get_seconds_since_last(self, src: str, current_ts: datetime) -> float | None:
        """
        Return elapsed seconds since the previous event for src_entity.

        Returns None if this is the first-ever event for this entity.
        None is the correct sentinel — callers must NOT impute 0.0, because
        0.0 would imply an instantaneous gap, not the absence of history.

        Parameters
        ----------
        src: source entity identifier
        current_ts: UTC-aware timestamp of the current event being featurized
        """
        last = self._entity_last_seen.get(src)
        if last is None:
            return None
        delta = current_ts - last
        return delta.total_seconds()

    # ------------------------------------------------------------------
    # WRITE method — call this AFTER all reads for the current event
    # ------------------------------------------------------------------

    def record_event(self, event: CanonicalEvent) -> None:
        """
        Update all internal state to reflect that `event` has now been observed.

        MUST be called AFTER all get_* reads for the current event.
        Calling this before reading will include the current event in its own
        feature computation — that is lookahead leakage.

        Parameters
        ----------
        event: the CanonicalEvent that was just featurized
        """
        src = event.src_entity
        dst = event.dst_entity

        # Increment pair count
        self._pair_counts[(src, dst)] += 1

        # Increment process count (only if process_name present)
        if event.process_name is not None:
            self._process_counts[(src, event.process_name)] += 1

        # Increment event-type count
        self._event_type_counts[(src, event.event_type.value)] += 1

        # Update last-seen timestamp
        self._entity_last_seen[src] = event.timestamp

        # Update distinct destination set (only for events with a real destination)
        if dst is not None:
            self._entity_dst_seen[src].add(dst)

    # ------------------------------------------------------------------
    # Inspection helpers (for tests and debugging)
    # ------------------------------------------------------------------

    @property
    def entity_count(self) -> int:
        """Number of distinct src_entities seen so far."""
        return len(self._entity_last_seen)

    @property
    def total_pairs_seen(self) -> int:
        """Total count of (src, dst) pair observations recorded."""
        return sum(self._pair_counts.values())

    def __repr__(self) -> str:
        return (
            f"EntityProfileStore("
            f"entities={self.entity_count}, "
            f"pairs_seen={self.total_pairs_seen})"
        )
