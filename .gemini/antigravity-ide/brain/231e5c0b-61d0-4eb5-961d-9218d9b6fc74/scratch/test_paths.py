from datetime import UTC, datetime

from ghostroute.detection.schema import AnomalyScore, DetectionResult
from ghostroute.graph.build import build_graph
from ghostroute.reconstruction.reconstruct import reconstruct_attack_paths
from ghostroute.schema.canonical_event import CanonicalEvent, EventType

e1 = CanonicalEvent(
    event_id="evt-ab",
    timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
    source_type="goad",
    src_entity="A",
    dst_entity="B",
    event_type=EventType.logon,
)
e2 = CanonicalEvent(
    event_id="evt-bc",
    timestamp=datetime(2026, 7, 1, 10, 15, 0, tzinfo=UTC),
    source_type="goad",
    src_entity="B",
    dst_entity="C",
    event_type=EventType.logon,
)
e3 = CanonicalEvent(
    event_id="evt-cd",
    timestamp=datetime(2026, 7, 1, 10, 30, 0, tzinfo=UTC),
    source_type="goad",
    src_entity="C",
    dst_entity="D",
    event_type=EventType.logon,
)
e_noise = CanonicalEvent(
    event_id="evt-noise",
    timestamp=datetime(2026, 7, 1, 10, 10, 0, tzinfo=UTC),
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

print("Edges in Graph:")
for u, v, k, d in graph.edges(data=True, keys=True):
    print(f"Edge {k}: {u} -> {v}, next_edge_links: {d.get('next_edge_links')}")

paths = reconstruct_attack_paths(graph, max_gap_seconds=7200, min_hops=2)
print(f"\nTotal paths found: {len(paths)}")
for idx, p in enumerate(paths):
    print(f"\nPath {idx} (Score: {p.path_score:.4f}):")
    for hop in p.hops:
        print(f"  Hop {hop.event_id}: {hop.src_entity} -> {hop.dst_entity}, campaign_link_probability: {hop.campaign_link_probability}")
