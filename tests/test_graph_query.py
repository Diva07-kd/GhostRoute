"""
Tests for Temporal Query Helpers (Constraint 3)
"""

from datetime import datetime, timezone

from ghostroute.graph.build import build_graph
from ghostroute.graph.query import get_edges_in_time_window, get_incoming_edges_sorted, get_outgoing_edges_sorted
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def test_outgoing_edges_returned_in_temporal_order_regardless_of_insertion_order():
    """
    Constraint 3 Test: Verify that outgoing edges for a node are returned in
    strict timestamp ascending order even if events were inserted out of order.
    """
    # Insert events out of chronological order: t=12:00, t=09:00, t=10:30
    e1 = CanonicalEvent(
        event_id="evt-1200",
        timestamp=datetime(2026, 7, 1, 12, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="attacker",
        dst_entity="HOST3",
        event_type=EventType.process_create,
    )
    e2 = CanonicalEvent(
        event_id="evt-0900",
        timestamp=datetime(2026, 7, 1, 9, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="attacker",
        dst_entity="HOST1",
        event_type=EventType.logon,
    )
    e3 = CanonicalEvent(
        event_id="evt-1030",
        timestamp=datetime(2026, 7, 1, 10, 30, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="attacker",
        dst_entity="HOST2",
        event_type=EventType.network_connection,
    )

    graph = build_graph([e1, e2, e3])

    outgoing = get_outgoing_edges_sorted(graph, "attacker")

    assert len(outgoing) == 3
    assert outgoing[0]["event_id"] == "evt-0900"
    assert outgoing[1]["event_id"] == "evt-1030"
    assert outgoing[2]["event_id"] == "evt-1200"


def test_incoming_edges_returned_in_temporal_order():
    e1 = CanonicalEvent(
        event_id="evt-late",
        timestamp=datetime(2026, 7, 1, 15, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="USER2",
        dst_entity="TARGET_HOST",
        event_type=EventType.logon,
    )
    e2 = CanonicalEvent(
        event_id="evt-early",
        timestamp=datetime(2026, 7, 1, 8, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="USER1",
        dst_entity="TARGET_HOST",
        event_type=EventType.logon,
    )

    graph = build_graph([e1, e2])

    incoming = get_incoming_edges_sorted(graph, "TARGET_HOST")

    assert len(incoming) == 2
    assert incoming[0]["event_id"] == "evt-early"
    assert incoming[1]["event_id"] == "evt-late"


def test_time_window_filtering():
    e1 = CanonicalEvent(
        event_id="evt-1",
        timestamp=datetime(2026, 7, 1, 9, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="A",
        dst_entity="B",
        event_type=EventType.logon,
    )
    e2 = CanonicalEvent(
        event_id="evt-2",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="B",
        dst_entity="C",
        event_type=EventType.process_create,
    )
    e3 = CanonicalEvent(
        event_id="evt-3",
        timestamp=datetime(2026, 7, 1, 11, 0, 0, tzinfo=timezone.utc),
        source_type="goad",
        src_entity="C",
        dst_entity="D",
        event_type=EventType.logon,
    )

    graph = build_graph([e1, e2, e3])

    window_edges = get_edges_in_time_window(
        graph,
        start=datetime(2026, 7, 1, 9, 30, 0, tzinfo=timezone.utc),
        end=datetime(2026, 7, 1, 10, 30, 0, tzinfo=timezone.utc),
    )

    assert len(window_edges) == 1
    assert window_edges[0]["event_id"] == "evt-2"
