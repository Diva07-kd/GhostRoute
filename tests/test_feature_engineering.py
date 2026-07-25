"""
Unit tests for the new Behavioral, Temporal, and Graph-Aware Feature Engineering Layer.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import networkx as nx
import pytest

from ghostroute.features.entity_profile import EntityProfileStore
from ghostroute.features.temporal_features import extract_temporal_features
from ghostroute.features.graph_features import extract_graph_features
from ghostroute.features.behaviour_features import extract_behaviour_features
from ghostroute.features.process_features import extract_process_features
from ghostroute.features.fusion import FeatureFusion
from ghostroute.schema.canonical_event import CanonicalEvent


@pytest.fixture
def clean_store():
    return EntityProfileStore()


@pytest.fixture
def base_timestamp():
    return datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)


def make_event(
    event_id: str,
    timestamp: datetime,
    src_entity: str = "U1",
    dst_entity: str | None = None,
    event_type: str = "logon",
    process_name: str | None = None,
    parent_process: str | None = None,
    command_line: str | None = None,
) -> CanonicalEvent:
    return CanonicalEvent(
        event_id=event_id,
        timestamp=timestamp,
        source_type="goad",
        src_entity=src_entity,
        dst_entity=dst_entity,
        event_type=event_type,
        process_name=process_name,
        parent_process=parent_process,
        command_line=command_line,
    )


class TestTemporalFeatures:
    def test_extract_temporal_features_basic(self, clean_store, base_timestamp):
        ev1 = make_event("e1", base_timestamp, src_entity="U1")
        clean_store.record_event(ev1)

        ev2 = make_event("e2", base_timestamp + timedelta(seconds=10), src_entity="U1")
        features = extract_temporal_features(ev2, clean_store)

        assert features["hour_of_day"] == 10
        assert features["day_of_week"] == 0  # Monday
        assert features["is_off_hours"] is False
        assert features["seconds_since_last_event_for_src_entity"] == 10.0
        assert features["authentication_burst_count"] == 1
        assert features["failed_login_ratio"] == 0.0
        assert features["successful_login_ratio"] == 1.0


class TestGraphFeatures:
    def test_extract_graph_features_structural(self, clean_store, base_timestamp):
        ev1 = make_event("e1", base_timestamp, src_entity="H1", dst_entity="H2")
        clean_store.record_event(ev1)

        ev2 = make_event("e2", base_timestamp + timedelta(seconds=5), src_entity="H2", dst_entity="H3")
        clean_store.record_event(ev2)

        ev3 = make_event("e3", base_timestamp + timedelta(seconds=10), src_entity="H1", dst_entity="H3")
        features = extract_graph_features(ev3, clean_store)

        assert features["host_degree"] > 0
        assert features["host_out_degree"] > 0
        assert features["jaccard_similarity"] > 0.0
        assert features["shared_neighbors"] >= 1
        assert features["graph_distance"] == 2 or features["graph_distance"] == -1


class TestBehaviourFeatures:
    def test_extract_behaviour_features_attacker(self, clean_store, base_timestamp):
        ev1 = make_event(
            "e1", base_timestamp, src_entity="U1", command_line="powershell.exe -EncodedCommand XXX"
        )
        clean_store.record_event(ev1)

        ev2 = make_event(
            "e2", base_timestamp + timedelta(seconds=5), src_entity="U1", command_line="whoami /priv"
        )
        features = extract_behaviour_features(ev2, clean_store)

        assert features["admin_tool_usage_count"] == 1
        assert features["privilege_escalation_depth"] == 1
        assert features["remote_execution_count"] == 1


class TestProcessFeatures:
    def test_extract_process_features_lineage(self, clean_store, base_timestamp):
        ev1 = make_event(
            "e1", base_timestamp, src_entity="U1", process_name="cmd.exe", parent_process="explorer.exe"
        )
        clean_store.record_event(ev1)

        ev2 = make_event(
            "e2",
            base_timestamp + timedelta(seconds=5),
            src_entity="U1",
            process_name="powershell.exe",
            parent_process="cmd.exe",
        )
        features = extract_process_features(ev2, clean_store)

        assert features["process_chain_depth"] == 2
        assert features["parent_process_depth"] == 1
        assert features["parent_child_consistency"] == 0.0  # Transition cmd -> powershell has not been seen yet


class TestFeatureFusion:
    def test_fusion_normalisation_and_interaction(self):
        fusion = FeatureFusion()

        temporal = {
            "authentication_burst_count": 5,
            "failed_login_ratio": 0.2,
            "successful_login_ratio": 0.8,
            "mean_interarrival_time": 12.5,
            "login_frequency": 2.0,
            "beacon_interval_mean": 10.0,
            "beacon_interval_std": 1.0,
            "authentication_entropy": 1.5,
            "hour_of_day": 9,
            "day_of_week": 4,
            "is_off_hours": False,
        }
        graph = {
            "host_degree": 3,
            "host_in_degree": 1,
            "host_out_degree": 2,
            "betweenness_centrality": 0.05,
            "closeness_centrality": 0.4,
            "pagerank": 0.1,
            "host_centrality_rank": 2,
            "shared_neighbors": 1,
            "jaccard_similarity": 0.33,
            "graph_distance": 2,
            "common_parent_hosts": 0,
            "entity_revisit_count": 1,
            "pivot_host_score": 2.0,
            "community_membership": 0,
            "bridge_node_score": 0.05,
        }
        behaviour = {
            "lateral_speed": 1.5,
            "privilege_escalation_depth": 1,
            "credential_reuse_score": 2,
            "admin_tool_usage_count": 4,
            "service_creation_frequency": 0.2,
            "process_injection_indicator": False,
            "remote_execution_count": 1,
            "credential_access_frequency": 0.0,
            "unique_destination_count": 2,
            "unique_source_count": 1,
            "session_overlap_score": 1.0,
            "host_hopping_rate": 0.5,
            "command_diversity": 1.2,
            "living_off_the_land_score": 3,
            "recon_activity_score": 0.0,
        }
        process = {
            "process_chain_depth": 3,
            "parent_process_depth": 2,
            "child_process_count": 1,
            "ancestry_entropy": 0.8,
            "command_line_similarity": 0.55,
            "process_rarity": 0.1,
            "service_spawn_depth": 0,
            "parent_child_consistency": 1.0,
            "process_transition_probability": 0.9,
        }

        # First pass to build running stats
        t1, g1, b1, p1 = fusion.fuse_features(temporal, graph, behaviour, process)

        # Second pass to get normalized values
        t2, g2, b2, p2 = fusion.fuse_features(temporal, graph, behaviour, process)

        assert -5.0 <= t2["authentication_burst_count"] <= 5.0
        assert -5.0 <= g2["pagerank"] <= 5.0
        assert -5.0 <= b2["lateral_speed"] <= 5.0
        assert -5.0 <= p2["process_transition_probability"] <= 5.0
