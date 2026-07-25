"""
Unit and Integration Tests for Attack Route Ground Truth & Reconstruction Evaluation Framework.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import pytest
from ghostroute.schema.canonical_event import CanonicalEvent, EventType
from ghostroute.reconstruction.schema import PathHop
from ghostroute.reconstruction.attack_route_schema import AttackRoute, RouteHop
from ghostroute.reconstruction.route_builder import RouteBuilder
from ghostroute.reconstruction.route_matcher import RouteMatcher
from ghostroute.reconstruction.route_metrics import RouteMetricsCalculator


@pytest.fixture
def base_time():
    return datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)


def make_canonical_event(
    event_id: str,
    timestamp: datetime,
    src: str,
    dst: str | None = None,
    event_type: EventType = EventType.logon,
    is_malicious: bool = False,
) -> CanonicalEvent:
    return CanonicalEvent(
        event_id=event_id,
        timestamp=timestamp,
        source_type="goad",
        src_entity=src,
        dst_entity=dst,
        event_type=event_type,
        extra={"is_malicious": is_malicious},
    )


def make_path_hop(
    event_id: str,
    timestamp: datetime,
    src: str,
    dst: str,
) -> PathHop:
    return PathHop(
        event_id=event_id,
        src_entity=src,
        dst_entity=dst,
        timestamp=timestamp,
        event_type="logon",
    )


def test_attack_route_schema_and_builder(base_time):
    # 1. Build Route from CanonicalEvents
    ev1 = make_canonical_event("ev-1", base_time, "Internet", "Host-A", is_malicious=True)
    ev2 = make_canonical_event("ev-2", base_time + timedelta(seconds=10), "Host-A", "Host-B", is_malicious=True)
    ev3 = make_canonical_event("ev-3", base_time + timedelta(seconds=20), "Host-B", "DC-1", is_malicious=True)

    route_gt = RouteBuilder.from_canonical_events(
        campaign_id="CAMP-AD-01",
        events=[ev1, ev2, ev3],
        ground_truth_confidence=0.95,
        expected_final_target="DC-1",
        expected_privilege_level="SYSTEM",
        expected_exit_node="Host-B",
        expected_attack_outcome="Compromised",
    )

    assert route_gt.campaign_id == "CAMP-AD-01"
    assert route_gt.expected_final_target == "DC-1"
    assert route_gt.expected_privilege_level == "SYSTEM"
    assert route_gt.expected_exit_node == "Host-B"
    assert route_gt.expected_attack_outcome == "Compromised"
    assert route_gt.ground_truth_confidence == 0.95
    assert route_gt.expected_route_length == 3
    assert len(route_gt.hops) == 3
    assert route_gt.ordered_nodes == ["Internet", "Host-A", "Host-B", "DC-1"]
    assert route_gt.ordered_edges == [
        ("Internet", "Host-A"),
        ("Host-A", "Host-B"),
        ("Host-B", "DC-1"),
    ]


def test_route_matcher_and_metrics_exact_match(base_time):
    # 1. Ground Truth Route
    ev1 = make_canonical_event("ev-1", base_time, "Internet", "Host-A", is_malicious=True)
    ev2 = make_canonical_event("ev-2", base_time + timedelta(seconds=10), "Host-A", "Host-B", is_malicious=True)
    route_gt = RouteBuilder.from_canonical_events("CAMP-1", [ev1, ev2])

    # 2. Predicted Route (Matches Ground Truth exactly)
    hop1 = make_path_hop("ev-1", base_time, "Internet", "Host-A")
    hop2 = make_path_hop("ev-2", base_time + timedelta(seconds=10), "Host-A", "Host-B")
    route_pred = RouteBuilder.from_path_hops("CAMP-1", [hop1, hop2])

    # 3. Match and Calculate Metrics
    comparison = RouteMatcher.match(route_pred, route_gt)
    metrics = RouteMetricsCalculator.calculate(route_pred, route_gt, comparison)

    assert not comparison.has_loop
    assert len(comparison.missing_hops) == 0
    assert len(comparison.extra_hops) == 0
    assert comparison.ordering_preserved

    assert metrics.complete_route_accuracy == 1.0
    assert metrics.node_precision == 1.0
    assert metrics.node_recall == 1.0
    assert metrics.edge_precision == 1.0
    assert metrics.edge_recall == 1.0
    assert metrics.route_f1 == 1.0
    assert metrics.normalized_edit_distance == 1.0


def test_route_matcher_and_metrics_mismatches_and_loops(base_time):
    # 1. Ground Truth Route: Internet -> Host-A -> Host-B -> DC-1
    ev1 = make_canonical_event("ev-1", base_time, "Internet", "Host-A", is_malicious=True)
    ev2 = make_canonical_event("ev-2", base_time + timedelta(seconds=10), "Host-A", "Host-B", is_malicious=True)
    ev3 = make_canonical_event("ev-3", base_time + timedelta(seconds=20), "Host-B", "DC-1", is_malicious=True)
    route_gt = RouteBuilder.from_canonical_events("CAMP-1", [ev1, ev2, ev3])

    # 2. Predicted Route: Internet -> Host-A -> Host-B -> Host-A (Introduces loop and missing DC-1 target)
    hop1 = make_path_hop("ev-1", base_time, "Internet", "Host-A")
    hop2 = make_path_hop("ev-2", base_time + timedelta(seconds=10), "Host-A", "Host-B")
    hop3 = make_path_hop("ev-4", base_time + timedelta(seconds=15), "Host-B", "Host-A")
    route_pred = RouteBuilder.from_path_hops("CAMP-1", [hop1, hop2, hop3])

    # 3. Match and Calculate Metrics
    comparison = RouteMatcher.match(route_pred, route_gt)
    metrics = RouteMetricsCalculator.calculate(route_pred, route_gt, comparison)

    assert comparison.has_loop
    assert "Host-A" in comparison.loop_nodes
    assert ("Host-B", "DC-1") in comparison.missing_hops
    assert ("Host-B", "Host-A") in comparison.extra_hops

    assert metrics.complete_route_accuracy == 0.0
    assert metrics.node_precision == 1.0  # Internet, Host-A, Host-B all exist in GT
    assert metrics.node_recall == 0.75    # Missing DC-1 (3/4)
    assert metrics.edge_precision == 2/3
    assert metrics.edge_recall == 2/3
    assert metrics.lcs_ratio == 0.75
    assert metrics.normalized_edit_distance < 1.0
