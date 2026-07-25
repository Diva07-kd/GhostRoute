"""
Unit and integration tests for the Unified Security Correlation Engine.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
from ghostroute.correlation.correlation_engine import CorrelationEngine


def test_correlation_engine_groups_by_identity_and_temporal():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    # Related events: logon + process by same user on workstation
    e1 = CanonicalEvent(
        event_id="evt-1",
        timestamp=base_time,
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.logon,
        logon_id="0xabc",
        extra={"user": "alice", "host": "WORKSTATION01"},
    )
    e2 = CanonicalEvent(
        event_id="evt-2",
        timestamp=base_time + timedelta(seconds=60),
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.process_create,
        extra={"user": "alice", "host": "WORKSTATION01"},
    )

    # Disconnected event: different user, different workstation
    e3 = CanonicalEvent(
        event_id="evt-3",
        timestamp=base_time + timedelta(seconds=120),
        source_type="goad",
        src_entity="bob",
        dst_entity="WORKSTATION02",
        event_type=EventType.logon,
        logon_id="0xdef",
        extra={"user": "bob", "host": "WORKSTATION02"},
    )

    engine = CorrelationEngine(max_gap_seconds=300.0)
    sessions = engine.correlate([e1, e2, e3])

    # Should partition into two sessions: (e1 + e2) and (e3)
    assert len(sessions) == 2

    # Verify session 1 (e1, e2)
    s1 = next(s for s in sessions if s.session_id == "evt-1")
    assert len(s1.event_ids) == 2
    assert "evt-1" in s1.event_ids
    assert "evt-2" in s1.event_ids
    assert s1.confidence == 0.85  # baseline + identity + host/process match

    # Verify session 2 (e3)
    s2 = next(s for s in sessions if s.session_id == "evt-3")
    assert len(s2.event_ids) == 1
    assert "evt-3" in s2.event_ids
    assert s2.confidence == 0.5   # baseline only (no relationship match within session)


def test_correlation_engine_splits_on_temporal_gap():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    # Events match identity, but are separated by 10 minutes (max gap is 5 minutes)
    e1 = CanonicalEvent(
        event_id="evt-1",
        timestamp=base_time,
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.logon,
        logon_id="0xabc",
        extra={"user": "alice", "host": "WORKSTATION01"},
    )
    e2 = CanonicalEvent(
        event_id="evt-2",
        timestamp=base_time + timedelta(minutes=10),
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.process_create,
        extra={"user": "alice", "host": "WORKSTATION01"},
    )

    engine = CorrelationEngine(max_gap_seconds=300.0)
    sessions = engine.correlate([e1, e2])

    # Should split into two sessions because of temporal gap
    assert len(sessions) == 2
