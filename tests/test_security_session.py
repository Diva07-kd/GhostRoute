"""
Unit tests for the SecuritySession model and SessionBuilder.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
from ghostroute.correlation.security_session import SecuritySession
from ghostroute.correlation.session_builder import SessionBuilder


def test_security_session_schema_and_building():
    e1 = CanonicalEvent(
        event_id="evt-1",
        timestamp=datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.logon,
        logon_id="0x123",
        extra={"anomaly_score": 0.2, "rule_match_ids": ["sigma-logon-01"]},
    )
    e2 = CanonicalEvent(
        event_id="evt-2",
        timestamp=datetime(2026, 7, 20, 10, 2, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.process_create,
        process_name="cmd.exe",
        command_line="whoami",
        extra={"anomaly_score": 0.8, "rule_match_ids": ["sigma-whoami"]},
    )

    session = SessionBuilder.build_session(
        events=[e1, e2],
        has_identity=True,
        has_host=True,
    )

    assert session.session_id == "evt-1"
    assert session.user == "alice"
    assert session.host == "alice"
    assert session.destination_host == "WORKSTATION01"
    assert session.start_time == e1.timestamp
    assert session.end_time == e2.timestamp

    # Check partition list
    assert len(session.authentication_events) == 1
    assert len(session.process_events) == 1
    assert len(session.network_events) == 0

    # Check properties
    assert session.event_id == "evt-1"
    assert session.timestamp == e1.timestamp
    assert session.command_line == "whoami"
    assert session.logon_id == "0x123"

    # Aggregated fields
    assert session.risk_score == 0.8
    assert set(session.extra["rule_match_ids"]) == {"sigma-logon-01", "sigma-whoami"}
    assert session.confidence == 0.85  # 0.5 baseline + 0.2 identity + 0.15 host
