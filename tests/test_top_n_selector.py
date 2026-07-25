"""
Unit tests for Top-N selection with asset coverage.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.reconstruction.schema import AttackPath, PathHop
from ghostroute.ranking.top_n_selector import TopNSelector


def test_top_n_selector_coverage():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    # Path A: host-a -> host-b
    h_a = PathHop(event_id="e1", src_entity="host-a", dst_entity="host-b", timestamp=base_time, event_type="logon")
    p_a = AttackPath.build([h_a], 0.90, "goad")
    # Path B: host-a -> host-b (redundant with A)
    h_b = PathHop(event_id="e2", src_entity="host-a", dst_entity="host-b", timestamp=base_time, event_type="logon")
    p_b = AttackPath.build([h_b], 0.85, "goad")
    # Path C: host-c -> host-d (novel coverage)
    h_c = PathHop(event_id="e3", src_entity="host-c", dst_entity="host-d", timestamp=base_time, event_type="logon")
    p_c = AttackPath.build([h_c], 0.80, "goad")

    selected = TopNSelector.select_top_n([p_a, p_b, p_c], n=2)

    # Top-N should select p_a (highest score) and p_c (novel coverage), skipping redundant p_b
    assert len(selected) == 2
    assert p_a in selected
    assert p_c in selected
