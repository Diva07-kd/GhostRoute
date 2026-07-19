"""
Tests for Loop Avoidance & Visited Nodes Constraint (Constraint 2)
"""

from datetime import datetime, timezone

from ghostroute.detection.schema import AnomalyScore, DetectionResult
from ghostroute.graph.build import build_graph
from ghostroute.reconstruction.traversal import find_time_respecting_paths
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def test_traversal_no_repeat_nodes():
    """
    Constraint 2 Test: A -> B -> A -> C sequence where A is re-visited.
    Assert that the traversal refuses to extend a path back to a node it already visited.
    """
    e1 = CanonicalEvent(
        event_id="evt-1",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="A",
        dst_entity="B",
        event_type=EventType.logon,
    )
    e2 = CanonicalEvent(
        event_id="evt-2",
        timestamp=datetime(2026, 7, 1, 10, 5, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="B",
        dst_entity="A",  # Loops back to A
        event_type=EventType.logon,
    )
    e3 = CanonicalEvent(
        event_id="evt-3",
        timestamp=datetime(2026, 7, 1, 10, 10, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="A",
        dst_entity="C",
        event_type=EventType.logon,
    )

    d1 = DetectionResult(event_id="evt-1", timestamp=e1.timestamp, src_entity="A", dst_entity="B", is_flagged=True, anomaly_score=AnomalyScore(event_id="evt-1", raw_score=-0.8, is_anomalous=True))
    d2 = DetectionResult(event_id="evt-2", timestamp=e2.timestamp, src_entity="B", dst_entity="A", is_flagged=True, anomaly_score=AnomalyScore(event_id="evt-2", raw_score=-0.8, is_anomalous=True))
    d3 = DetectionResult(event_id="evt-3", timestamp=e3.timestamp, src_entity="A", dst_entity="C", is_flagged=True, anomaly_score=AnomalyScore(event_id="evt-3", raw_score=-0.8, is_anomalous=True))

    graph = build_graph([e1, e2, e3], [d1, d2, d3])

    # Enforce loop-avoidance. With min_hops=1, the path starting from evt-1 should go A -> B and STOP.
    # It must NOT extend to evt-2 (B -> A) because A is already in visited nodes.
    paths_min1 = find_time_respecting_paths(graph, max_gap_seconds=3600, min_hops=1)
    paths_from_e1 = [p for p in paths_min1 if p[0].event_id == "evt-1"]

    assert len(paths_from_e1) == 1
    p = paths_from_e1[0]
    assert len(p) == 1
    assert p[0].event_id == "evt-1"

    # With min_hops=2, the path starting from B -> A (evt-2) can go to A -> C (evt-3)
    # because B, A, C is a valid loop-free sequence.
    paths_min2 = find_time_respecting_paths(graph, max_gap_seconds=3600, min_hops=2)
    assert len(paths_min2) == 1
    p2 = paths_min2[0]
    assert len(p2) == 2
    assert p2[0].event_id == "evt-2"
    assert p2[1].event_id == "evt-3"

