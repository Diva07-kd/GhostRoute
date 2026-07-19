"""
Tests for Reconstruction schema and serialization
"""

from datetime import datetime, timezone

import pytest

from ghostroute.reconstruction.schema import AttackPath, PathHop


def test_path_hop_datetime_parsing():
    hop = PathHop(
        event_id="evt-01",
        src_entity="alice",
        dst_entity="WORKSTATION1",
        timestamp="2026-07-19T10:00:00+00:00",
        event_type="logon",
    )
    assert hop.timestamp.tzinfo == timezone.utc
    assert hop.timestamp == datetime(2026, 7, 19, 10, 0, 0, tzinfo=timezone.utc)


def test_attack_path_stable_id():
    h1 = PathHop(
        event_id="evt-01",
        src_entity="alice",
        dst_entity="WORKSTATION1",
        timestamp=datetime(2026, 7, 19, 10, 0, 0, tzinfo=timezone.utc),
        event_type="logon",
    )
    h2 = PathHop(
        event_id="evt-02",
        src_entity="WORKSTATION1",
        dst_entity="WORKSTATION2",
        timestamp=datetime(2026, 7, 19, 10, 5, 0, tzinfo=timezone.utc),
        event_type="process_create",
    )

    path1 = AttackPath.build([h1, h2], path_score=1.5, source_type="goad")
    path2 = AttackPath.build([h1, h2], path_score=2.0, source_type="goad")

    # The stable ID is solely determined by ordered event_ids, so path1.path_id must equal path2.path_id
    assert path1.path_id == path2.path_id
    assert path1.entry_point == "alice"
    assert path1.terminal_point == "WORKSTATION2"
    assert path1.hop_count == 2


def test_attack_path_empty_raises():
    with pytest.raises(ValueError, match="Attack path must contain at least one hop."):
        AttackPath.build([], path_score=0.0, source_type="goad")
