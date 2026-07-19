"""
Tests for Graph Structural Statistics & Cross-Phase Fanout Consistency
"""

from datetime import datetime, timezone

from ghostroute.features.entity_profile import EntityProfileStore
from ghostroute.features.frequency_features import build_frequency_features
from ghostroute.graph.build import build_graph
from ghostroute.graph.stats import graph_summary, top_n_by_fanout
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def test_graph_summary_counts():
    e1 = CanonicalEvent(
        event_id="e1",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="A",
        dst_entity="B",
        event_type=EventType.logon,
    )
    e2 = CanonicalEvent(
        event_id="e2",
        timestamp=datetime(2026, 7, 1, 10, 5, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="A",
        dst_entity="C",
        event_type=EventType.network_connection,
    )

    graph = build_graph([e1, e2])

    stats = graph_summary(graph)
    assert stats["node_count"] == 3
    assert stats["edge_count"] == 2
    assert stats["flagged_edge_count"] == 0
    assert stats["distinct_source_entities"] == 1
    assert stats["distinct_dest_entities"] == 2


def test_top_n_fanout():
    e1 = CanonicalEvent(
        event_id="e1",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="HIGH_FANOUT",
        dst_entity="HOST1",
        event_type=EventType.logon,
    )
    e2 = CanonicalEvent(
        event_id="e2",
        timestamp=datetime(2026, 7, 1, 10, 1, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="HIGH_FANOUT",
        dst_entity="HOST2",
        event_type=EventType.logon,
    )
    e3 = CanonicalEvent(
        event_id="e3",
        timestamp=datetime(2026, 7, 1, 10, 2, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="LOW_FANOUT",
        dst_entity="HOST1",
        event_type=EventType.logon,
    )

    graph = build_graph([e1, e2, e3])

    top = top_n_by_fanout(graph, n=2)
    assert len(top) == 2
    assert top[0] == ("HIGH_FANOUT", 2)
    assert top[1] == ("LOW_FANOUT", 1)


def test_fanout_consistency_with_phase2_feature_engineering():
    """
    Cross-Phase Sanity Check: For any entity, its final graph fanout
    (distinct destination nodes connected via outgoing edges in Phase 4)
    must be GREATER THAN OR EQUAL TO the max dst_entity_fanout_for_src_entity
    calculated causally during Phase 2 feature engineering.
    """
    events = [
        CanonicalEvent(
            event_id="e1",
            timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=timezone.utc),
            source_type="goad",
            src_entity="actor1",
            dst_entity="hostA",
            event_type=EventType.logon,
        ),
        CanonicalEvent(
            event_id="e2",
            timestamp=datetime(2026, 7, 1, 10, 10, 0, tzinfo=timezone.utc),
            source_type="goad",
            src_entity="actor1",
            dst_entity="hostB",
            event_type=EventType.network_connection,
        ),
        CanonicalEvent(
            event_id="e3",
            timestamp=datetime(2026, 7, 1, 10, 20, 0, tzinfo=timezone.utc),
            source_type="goad",
            src_entity="actor1",
            dst_entity="hostA",
            event_type=EventType.logon,
        ),
        CanonicalEvent(
            event_id="e4",
            timestamp=datetime(2026, 7, 1, 10, 30, 0, tzinfo=timezone.utc),
            source_type="goad",
            src_entity="actor1",
            dst_entity="hostC",
            event_type=EventType.logon,
        ),
    ]

    # 1. Run through Phase 2 EntityProfileStore & build_frequency_features
    store = EntityProfileStore()
    phase2_max_fanout = 0
    for evt in events:
        freq_feats = build_frequency_features(evt, store)
        phase2_max_fanout = max(phase2_max_fanout, freq_feats["dst_entity_fanout_for_src_entity"])
        store.record_event(evt)

    # 2. Build Phase 4 MultiDiGraph
    graph = build_graph(events)
    final_graph_fanout = len(set(graph.successors("actor1")))

    # 3. Assert Inequality Holds: Graph Fanout (3) >= Phase 2 Causal Max Fanout (2)
    assert final_graph_fanout >= phase2_max_fanout
    assert final_graph_fanout == 3
