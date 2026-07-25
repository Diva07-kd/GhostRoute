"""
Unit tests for Attack Path Clustering logic.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ghostroute.reconstruction.schema import AttackPath, PathHop
from ghostroute.ranking.path_cluster import PathClusterer


def test_path_clustering():
    base_time = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)

    # Path A
    h1 = PathHop(
        event_id="e1",
        src_entity="host-a",
        dst_entity="host-b",
        timestamp=base_time,
        event_type="logon",
        rule_match_ids=["r1"],
    )
    p_a = AttackPath.build([h1], 0.80, "goad")

    # Path B (Highly overlapping with A)
    h2 = PathHop(
        event_id="e2",
        src_entity="host-a",
        dst_entity="host-b",
        timestamp=base_time,
        event_type="logon",
        rule_match_ids=["r2"],
    )
    p_b = AttackPath.build([h2], 0.82, "goad")

    # Path C (Completely distinct entities)
    h3 = PathHop(
        event_id="e3",
        src_entity="host-x",
        dst_entity="host-y",
        timestamp=base_time,
        event_type="logon",
        rule_match_ids=[],
    )
    p_c = AttackPath.build([h3], 0.40, "goad")

    clusters = PathClusterer.cluster_paths([p_a, p_b, p_c], threshold=0.60)

    # Should create 2 distinct clusters
    assert len(clusters) == 2
    # The first cluster (containing p_a and p_b) should have size 2
    assert clusters[0]["cluster_size"] == 2
