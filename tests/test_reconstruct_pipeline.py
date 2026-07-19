"""
Integration tests for Reconstruction Engine Pipeline
"""

from datetime import datetime, timezone

from ghostroute.detection.schema import AnomalyScore, DetectionResult
from ghostroute.graph.build import build_graph
from ghostroute.reconstruction.reconstruct import reconstruct_attack_paths
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def test_reconstruct_pipeline_integration():
    """
    Build a small synthetic graph with:
      - 3-hop chain: A -> B -> C -> D (flagged, time-respecting)
      - Unrelated noise edge: X -> Y (flagged, t=10:00)
    Assert that the correct chain is found, sorted, and ranked above noise.
    """
    e1 = CanonicalEvent(
        event_id="evt-ab",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="A",
        dst_entity="B",
        event_type=EventType.logon,
    )
    e2 = CanonicalEvent(
        event_id="evt-bc",
        timestamp=datetime(2026, 7, 1, 10, 15, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="B",
        dst_entity="C",
        event_type=EventType.logon,
    )
    e3 = CanonicalEvent(
        event_id="evt-cd",
        timestamp=datetime(2026, 7, 1, 10, 30, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="C",
        dst_entity="D",
        event_type=EventType.logon,
    )

    # Noise edge
    e_noise = CanonicalEvent(
        event_id="evt-noise",
        timestamp=datetime(2026, 7, 1, 10, 10, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="X",
        dst_entity="Y",
        event_type=EventType.logon,
    )

    d_ab = DetectionResult(event_id="evt-ab", timestamp=e1.timestamp, src_entity="A", dst_entity="B", is_flagged=True, anomaly_score=AnomalyScore(event_id="evt-ab", raw_score=-0.8, is_anomalous=True))
    d_bc = DetectionResult(event_id="evt-bc", timestamp=e2.timestamp, src_entity="B", dst_entity="C", is_flagged=True, anomaly_score=AnomalyScore(event_id="evt-bc", raw_score=-0.7, is_anomalous=True))
    d_cd = DetectionResult(event_id="evt-cd", timestamp=e3.timestamp, src_entity="C", dst_entity="D", is_flagged=True, anomaly_score=AnomalyScore(event_id="evt-cd", raw_score=-0.9, is_anomalous=True))
    d_noise = DetectionResult(event_id="evt-noise", timestamp=e_noise.timestamp, src_entity="X", dst_entity="Y", is_flagged=True, anomaly_score=AnomalyScore(event_id="evt-noise", raw_score=-0.1, is_anomalous=True))

    graph = build_graph([e1, e2, e3, e_noise], [d_ab, d_bc, d_cd, d_noise])

    paths = reconstruct_attack_paths(graph, max_gap_seconds=7200, min_hops=2)

    # Output paths should be sorted by path_score descending.
    # The 3-hop path A -> B -> C -> D should rank highest.
    assert len(paths) >= 1
    top_path = paths[0]

    assert top_path.hop_count == 3
    assert top_path.entry_point == "A"
    assert top_path.terminal_point == "D"
    assert top_path.hops[0].event_id == "evt-ab"
    assert top_path.hops[1].event_id == "evt-bc"
    assert top_path.hops[2].event_id == "evt-cd"
    assert top_path.source_type == "goad"
