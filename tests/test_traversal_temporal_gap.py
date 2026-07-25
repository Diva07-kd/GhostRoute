"""
Tests for Configurable Temporal Gap Bound (Constraint 1)
"""

from datetime import UTC, datetime

from ghostroute.detection.schema import AnomalyScore, DetectionResult
from ghostroute.graph.build import build_graph
from ghostroute.reconstruction.traversal import find_time_respecting_paths
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def test_traversal_temporal_gap_boundaries():
    """
    Constraint 1 Test: Ensure path extension respects max_gap_seconds limit:
      - Within limit: should chain.
      - Exceeding limit: should NOT chain.
    """
    e1 = CanonicalEvent(
        event_id="evt-1",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="A",
        dst_entity="B",
        event_type=EventType.logon,
    )
    e2_inside = CanonicalEvent(
        event_id="evt-2-inside",
        timestamp=datetime(2026, 7, 1, 11, 0, 0, tzinfo=UTC),  # 1 hour gap
        source_type="goad",
        src_entity="B",
        dst_entity="C",
        event_type=EventType.logon,
    )
    e3_outside = CanonicalEvent(
        event_id="evt-3-outside",
        timestamp=datetime(2026, 7, 1, 15, 0, 0, tzinfo=UTC),  # 5 hours gap from e1, 4 hours from e2
        source_type="goad",
        src_entity="C",
        dst_entity="D",
        event_type=EventType.logon,
    )

    d1 = DetectionResult(
        event_id="evt-1",
        timestamp=e1.timestamp,
        src_entity="A",
        dst_entity="B",
        is_flagged=True,
        anomaly_score=AnomalyScore(event_id="evt-1", raw_score=-0.8, is_anomalous=True),
    )
    d2 = DetectionResult(
        event_id="evt-2-inside",
        timestamp=e2_inside.timestamp,
        src_entity="B",
        dst_entity="C",
        is_flagged=True,
        anomaly_score=AnomalyScore(event_id="evt-2-inside", raw_score=-0.8, is_anomalous=True),
    )
    d3 = DetectionResult(
        event_id="evt-3-outside",
        timestamp=e3_outside.timestamp,
        src_entity="C",
        dst_entity="D",
        is_flagged=True,
        anomaly_score=AnomalyScore(event_id="evt-3-outside", raw_score=-0.8, is_anomalous=True),
    )

    graph = build_graph([e1, e2_inside, e3_outside], [d1, d2, d3])

    # Case A: max_gap_seconds = 7200 (2 hours)
    # e1 -> e2_inside is 1 hr (should chain).
    # e2_inside -> e3_outside is 4 hrs (should NOT chain).
    paths_short = find_time_respecting_paths(graph, max_gap_seconds=7200, min_hops=2, filter_subpaths=False)

    assert len(paths_short) == 1
    p = paths_short[0]
    assert len(p) == 2
    assert p[0].event_id == "evt-1"
    assert p[1].event_id == "evt-2-inside"

    # Case B: max_gap_seconds = 18000 (5 hours)
    # Both hops are within the limit (1 hr and 4 hrs).
    # Since any flagged edge can be a seed, we get paths starting from:
    # 1. evt-1: [evt-1, evt-2-inside, evt-3-outside] (length 3)
    # 2. evt-2-inside: [evt-2-inside, evt-3-outside] (length 2)
    paths_long = find_time_respecting_paths(graph, max_gap_seconds=18000, min_hops=2, filter_subpaths=False)

    assert len(paths_long) == 2
    # Verify presence of the 3-hop path
    paths_3hop = [p for p in paths_long if len(p) == 3]
    assert len(paths_3hop) == 1
    assert paths_3hop[0][0].event_id == "evt-1"
    assert paths_3hop[0][1].event_id == "evt-2-inside"
    assert paths_3hop[0][2].event_id == "evt-3-outside"

