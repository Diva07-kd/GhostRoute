"""
Tests for Graph Construction & Constraints (Constraints 1 & 2)
"""

from datetime import UTC, datetime

from ghostroute.detection.schema import (
    AnomalyScore,
    DetectionResult,
    RuleMatch,
    CampaignLinkPrediction,
)
from ghostroute.graph.build import build_graph
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def test_multi_edge_not_overwritten():
    """
    Constraint 1 Test: Ensure multiple events between the same (src, dst) pair
    create distinct edges keyed by event_id rather than overwriting each other.
    """
    e1 = CanonicalEvent(
        event_id="evt-001",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.logon,
        command_line="logon_1",
    )
    e2 = CanonicalEvent(
        event_id="evt-002",
        timestamp=datetime(2026, 7, 1, 11, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.logon,
        command_line="logon_2",
    )

    graph = build_graph([e1, e2])

    assert graph.number_of_nodes() == 2
    assert graph.number_of_edges() == 2

    # Assert distinct edge data attributes exist under respective keys
    edge_e1 = graph.get_edge_data("alice", "WORKSTATION01", key="evt-001")
    edge_e2 = graph.get_edge_data("alice", "WORKSTATION01", key="evt-002")

    assert edge_e1 is not None
    assert edge_e2 is not None
    assert edge_e1["command_line"] == "logon_1"
    assert edge_e2["command_line"] == "logon_2"


def test_unflagged_events_still_create_edges():
    """
    Constraint 2 Test: Ensure graph includes all canonical events,
    with detection result joined as attributes rather than used as a filter.
    """
    e_flagged = CanonicalEvent(
        event_id="evt-flagged",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="attacker",
        dst_entity="VICTIM01",
        event_type=EventType.process_create,
        command_line="psexec \\\\VICTIM01",
    )
    e_unflagged = CanonicalEvent(
        event_id="evt-unflagged",
        timestamp=datetime(2026, 7, 1, 10, 5, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="user",
        dst_entity="FILESERVER",
        event_type=EventType.logon,
    )

    det_flagged = DetectionResult(
        event_id="evt-flagged",
        timestamp=e_flagged.timestamp,
        src_entity="attacker",
        dst_entity="VICTIM01",
        rule_matches=[RuleMatch(rule_id="r1", rule_title="PsExec", event_id="evt-flagged")],
        anomaly_score=AnomalyScore(event_id="evt-flagged", raw_score=-0.8, is_anomalous=True),
        campaign_link_prediction=CampaignLinkPrediction(
            event_id="evt-flagged", predicted_class="T1021.002", predicted_probability=0.95, shap_top_features=[]
        ),
        is_flagged=True,
    )
    det_unflagged = DetectionResult(
        event_id="evt-unflagged",
        timestamp=e_unflagged.timestamp,
        src_entity="user",
        dst_entity="FILESERVER",
        rule_matches=[],
        anomaly_score=AnomalyScore(event_id="evt-unflagged", raw_score=0.1, is_anomalous=False),
        campaign_link_prediction=None,
        is_flagged=False,
    )

    graph = build_graph([e_flagged, e_unflagged], [det_flagged, det_unflagged])

    assert graph.number_of_edges() == 2

    edge_f = graph.get_edge_data("attacker", "VICTIM01", key="evt-flagged")
    edge_u = graph.get_edge_data("user", "FILESERVER", key="evt-unflagged")

    assert edge_f["is_flagged"] is True
    assert edge_f["rule_match_ids"] == ["r1"]
    assert edge_u["is_flagged"] is False
    assert edge_u["rule_match_ids"] == []


def test_dst_none_creates_node_skips_edge():
    """
    Test that events with dst_entity=None create src_entity node but no edge.
    """
    e_local = CanonicalEvent(
        event_id="evt-local",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="bob",
        dst_entity=None,
        event_type=EventType.process_create,
        process_name="notepad.exe",
    )

    graph = build_graph([e_local])

    assert graph.has_node("bob")
    assert graph.number_of_nodes() == 1
    assert graph.number_of_edges() == 0


def test_graph_annotators():
    """
    Test that individual annotators (annotate_sigma, annotate_anomaly, etc.)
    correctly enrich the graph edges with detection metrics.
    """
    from ghostroute.graph.build import annotate_sigma, annotate_anomaly, annotate_confidence, annotate_graph

    e1 = CanonicalEvent(
        event_id="evt-001",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="alice",
        dst_entity="WORKSTATION01",
        event_type=EventType.logon,
    )
    graph = build_graph([e1])

    det = DetectionResult(
        event_id="evt-001",
        timestamp=e1.timestamp,
        src_entity="alice",
        dst_entity="WORKSTATION01",
        rule_matches=[RuleMatch(rule_id="sigma-01", rule_title="Test Rule", event_id="evt-001")],
        anomaly_score=AnomalyScore(event_id="evt-001", raw_score=0.85, is_anomalous=True),
        campaign_link_prediction=None,
        campaign_link_probability=0.75,
        confidence_score=0.90,
        is_flagged=True,
        kill_chain_stage="Execution",
        severity="LOW",
    )

    graph = annotate_sigma(graph, [det])
    edge = graph.get_edge_data("alice", "WORKSTATION01", key="evt-001")
    assert edge["rule_match_ids"] == ["sigma-01"]
    assert edge["severity"] == "LOW"  # Default severity

    graph = annotate_anomaly(graph, [det])
    edge = graph.get_edge_data("alice", "WORKSTATION01", key="evt-001")
    assert edge["anomaly_score"] == 0.85

    graph = annotate_confidence(graph, [det])
    edge = graph.get_edge_data("alice", "WORKSTATION01", key="evt-001")
    assert edge["confidence_score"] == 0.90
    assert edge["is_flagged"] is True
    assert edge["kill_chain_stage"] == "Execution"

