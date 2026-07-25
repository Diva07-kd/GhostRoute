"""
Tests for Graph Persistence Round-Trip (Attribute Equality)
"""

from datetime import UTC, datetime

from ghostroute.detection.schema import (
    AnomalyScore,
    DetectionResult,
    RuleMatch,
    CampaignLinkPrediction,
)
from ghostroute.graph.build import build_graph
from ghostroute.graph.persistence import load_graph, save_graph
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


def test_persistence_round_trip_preserves_all_attributes(tmp_path):
    """
    Test a full round-trip: build a graph with multi-edges and detection annotations,
    save to JSON, load from JSON, and assert the reloaded graph is structurally
    and attribute-wise identical to the original.
    """
    e1 = CanonicalEvent(
        event_id="evt-001",
        timestamp=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="attacker",
        dst_entity="WORKSTATION01",
        event_type=EventType.logon,
        command_line="logon_1",
    )
    e2 = CanonicalEvent(
        event_id="evt-002",
        timestamp=datetime(2026, 7, 1, 11, 0, 0, tzinfo=UTC),
        source_type="goad",
        src_entity="attacker",
        dst_entity="WORKSTATION01",
        event_type=EventType.process_create,
        command_line="psexec.exe",
    )

    det = DetectionResult(
        event_id="evt-002",
        timestamp=e2.timestamp,
        src_entity="attacker",
        dst_entity="WORKSTATION01",
        rule_matches=[RuleMatch(rule_id="rule-psexec", rule_title="PsExec", event_id="evt-002")],
        anomaly_score=AnomalyScore(event_id="evt-002", raw_score=-0.75, is_anomalous=True),
        campaign_link_prediction=CampaignLinkPrediction(
            event_id="evt-002", predicted_class="malicious", predicted_probability=0.92, shap_top_features=[]
        ),
        campaign_link_probability=0.92,
        is_flagged=True,
    )

    original_graph = build_graph([e1, e2], [det])

    json_file = tmp_path / "test_graph.json"
    save_graph(original_graph, json_file)

    loaded_graph = load_graph(json_file)

    # 1. Structural Assertions
    assert loaded_graph.number_of_nodes() == original_graph.number_of_nodes()
    assert loaded_graph.number_of_edges() == original_graph.number_of_edges()

    # 2. Node Attribute Assertions
    assert loaded_graph.nodes["attacker"]["node_type"] == original_graph.nodes["attacker"]["node_type"]
    assert loaded_graph.nodes["attacker"]["first_seen"] == original_graph.nodes["attacker"]["first_seen"]

    # 3. Edge Attribute Assertions for Both Multi-Edges
    edge1_orig = original_graph.get_edge_data("attacker", "WORKSTATION01", key="evt-001")
    edge1_load = loaded_graph.get_edge_data("attacker", "WORKSTATION01", key="evt-001")
    assert edge1_load == edge1_orig

    edge2_orig = original_graph.get_edge_data("attacker", "WORKSTATION01", key="evt-002")
    edge2_load = loaded_graph.get_edge_data("attacker", "WORKSTATION01", key="evt-002")
    assert edge2_load == edge2_orig
    assert edge2_load["is_flagged"] is True
    assert edge2_load["rule_match_ids"] == ["rule-psexec"]
    assert edge2_load["campaign_link_probability"] == 0.92
