"""
Unit tests for attack route Jaccard deduplication.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.reconstruction.schema import AttackPath, PathHop
from ghostroute.ranking.path_deduplicator import PathDeduplicator


def test_jaccard_deduplication():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    # Path A
    h_a = PathHop(event_id="e1", src_entity="A", dst_entity="B", timestamp=base_time, event_type="logon")
    p_a = AttackPath.build([h_a], 0.90, "goad")
    # Path B (exact same nodes)
    h_b = PathHop(event_id="e2", src_entity="A", dst_entity="B", timestamp=base_time, event_type="logon")
    p_b = AttackPath.build([h_b], 0.80, "goad")
    # Path C (completely different nodes)
    h_c = PathHop(event_id="e3", src_entity="X", dst_entity="Y", timestamp=base_time, event_type="logon")
    p_c = AttackPath.build([h_c], 0.50, "goad")

    deduped = PathDeduplicator.deduplicate([p_a, p_b, p_c], threshold=0.85)

    assert len(deduped) == 2
    assert p_a in deduped
    assert p_b not in deduped
    assert p_c in deduped
