"""
GhostRoute — Attack Graph Reconstruction Engine Unit Tests
============================================================
Validates graph building, reasoning, chronological DFS path reconstruction,
ranking, kill chain mapping, tactic detectors, queries, statistics, validators, and exporters.
"""

from __future__ import annotations

import json
import pytest
import networkx as nx
from telemetry.models import CanonicalTelemetry
from attack_graph.models import AttackNode, AttackEdge, AttackGraph, AttackStage, AttackPath, AttackChain, IncidentCandidate
from attack_graph.graph_builder import AttackGraphBuilder
from attack_graph.graph_engine import AttackGraphEngine
from attack_graph.graph_reasoner import AttackGraphReasoner
from attack_graph.path_reconstructor import PathReconstructor
from attack_graph.attack_chain_builder import AttackChainBuilder
from attack_graph.attack_stage_classifier import AttackStageClassifier
from attack_graph.kill_chain_mapper import KillChainMapper
from attack_graph.attack_path_ranker import AttackPathRanker
from attack_graph.query import AttackGraphQueryService
from attack_graph.statistics import AttackGraphStatisticsCompiler
from attack_graph.validators import AttackGraphValidator
from attack_graph.export import AttackGraphExporter
from attack_graph.pack import AttackGraphKnowledgePack

# Mock classes for testing detections and evidence
class MockDetection:
    def __init__(self, id, name, rule_id, severity, techniques, event_id):
        self.id = id
        self.name = name
        self.rule_id = rule_id
        self.severity = severity
        self.techniques = techniques
        self.event_id = event_id

class MockEvidence:
    def __init__(self, id, source, confidence, techniques, canonical_event_id, timestamp):
        self.id = id
        self.source = source
        self.confidence = confidence
        self.techniques = techniques
        self.canonical_event_id = canonical_event_id
        self.timestamp = timestamp

class MockCTIPack:
    def __init__(self):
        self.records = {}
        self.actors = {}
        self.campaigns = {}
        self.malware = {}
        self.relationships = []


@pytest.fixture
def sample_events() -> list[CanonicalTelemetry]:
    return [
        CanonicalTelemetry(
            id="evt-1",
            timestamp="2026-07-24T12:00:00Z",
            host="DESKTOP-1",
            user="Administrator",
            process_name="cmd.exe",
            process_path="C:\\Windows\\System32\\cmd.exe",
            pid=1001,
            ppid=999,
            parent_process_path="C:\\Windows\\explorer.exe",
            source_type="evtx",
            event_type="process_creation",
            vendor_source="Security",
            extra={"scheduled_task_name": "UpdaterTask"}
        ),
        CanonicalTelemetry(
            id="evt-2",
            timestamp="2026-07-24T12:05:00Z",
            host="DESKTOP-1",
            user="Administrator",
            process_name="psexec.exe",
            process_path="C:\\Tools\\psexec.exe",
            pid=1002,
            ppid=1001,
            parent_process_path="C:\\Windows\\System32\\cmd.exe",
            source_type="evtx",
            event_type="process_creation",
            vendor_source="Security",
            command_line="psexec.exe \\\\DESKTOP-2 -u Admin cmd.exe"
        ),
        CanonicalTelemetry(
            id="evt-3",
            timestamp="2026-07-24T12:10:00Z",
            host="DESKTOP-2",
            user="Admin",
            process_name="cmd.exe",
            process_path="C:\\Windows\\System32\\cmd.exe",
            pid=2001,
            ppid=500,
            parent_process_path="C:\\Windows\\System32\\services.exe",
            source_type="evtx",
            event_type="process_creation",
            vendor_source="Security"
        ),
        CanonicalTelemetry(
            id="evt-4",
            timestamp="2026-07-24T12:15:00Z",
            host="DESKTOP-2",
            user="Admin",
            process_name="mimikatz.exe",
            process_path="C:\\Tools\\mimikatz.exe",
            pid=2002,
            ppid=2001,
            parent_process_path="C:\\Windows\\System32\\cmd.exe",
            source_type="evtx",
            event_type="process_creation",
            vendor_source="Security",
            command_line="mimikatz.exe sekurlsa::logonpasswords"
        )

    ]


@pytest.fixture
def sample_detections() -> list[MockDetection]:
    return [
        MockDetection(
            id="det-1",
            name="PsExec Remote Execution Tool",
            rule_id="SIG-01",
            severity="high",
            techniques=["T1021.001", "T1021"],
            event_id="evt-2"
        ),
        MockDetection(
            id="det-2",
            name="Mimikatz Credential Dumping",
            rule_id="SIG-02",
            severity="critical",
            techniques=["T1003"],
            event_id="evt-4"
        )
    ]


@pytest.fixture
def sample_evidence() -> list[MockEvidence]:
    return [
        MockEvidence(
            id="evd-1",
            source="Sigma Rules",
            confidence=90.0,
            techniques=["T1003"],
            canonical_event_id="evt-4",
            timestamp="2026-07-24T12:15:00Z"
        )
    ]


def test_models():
    """Verify that Pydantic models initialize correctly and enforce immutability."""
    node = AttackNode(id="host--123", node_type="Host", name="DESKTOP-1")
    assert node.id == "host--123"
    assert node.node_type == "Host"
    
    with pytest.raises(Exception):
        node.name = "NEW-NAME"  # Frozen check


def test_graph_builder_and_engine(sample_events, sample_detections, sample_evidence):
    """Verify building and storing graphs within the engine."""
    builder = AttackGraphBuilder()
    engine = AttackGraphEngine()

    graph = builder.build_graph(sample_events, sample_detections, sample_evidence)
    assert len(graph.nodes) > 0
    assert len(graph.edges) > 0

    engine.set_graph(graph)
    assert engine.get_graph() == graph
    assert engine.get_node(graph.nodes[0].id) is not None


def test_graph_reasoner(sample_events, sample_detections, sample_evidence):
    """Verify logical reasoning of implicit edges (Credential lateral reuse & task executions)."""
    builder = AttackGraphBuilder()
    reasoner = AttackGraphReasoner()

    graph = builder.build_graph(sample_events, sample_detections, sample_evidence)
    orig_edges_count = len(graph.edges)

    reasoned_graph = reasoner.reason_relations(graph)
    # Reasoned edges should have been added
    assert len(reasoned_graph.edges) >= orig_edges_count


def test_path_reconstructor(sample_events, sample_detections, sample_evidence):
    """Verify chronological traversal path reconstruction."""
    builder = AttackGraphBuilder()
    engine = AttackGraphEngine()
    reconstructor = PathReconstructor()

    graph = builder.build_graph(sample_events, sample_detections, sample_evidence)
    engine.set_graph(graph)

    paths = reconstructor.reconstruct_paths(engine.get_nx_graph())
    assert len(paths) > 0
    for path in paths:
        assert len(path.hops) >= 2


def test_attack_stage_classifier_and_kill_chain(sample_events):
    """Verify tactic classification and kill chain mapping orders."""
    classifier = AttackStageClassifier()
    mapper = KillChainMapper()

    node_cred = AttackNode(id="proc-1", node_type="Process", name="mimikatz.exe", properties={"command_line": "mimikatz.exe sekurlsa::logonpasswords"})
    node_discovery = AttackNode(id="proc-2", node_type="Process", name="whoami.exe", properties={"command_line": "whoami"})
    
    assert classifier.classify_node(node_cred) == "Credential Access"
    assert classifier.classify_node(node_discovery) == "Discovery"

    assert mapper.get_stage_order("Initial Access") == 0
    assert mapper.get_stage_order("Execution") == 1
    assert mapper.get_stage_order("Impact") == 10
    
    assert mapper.is_progression_ordered(["Initial Access", "Execution", "Lateral Movement"]) is True
    assert mapper.is_progression_ordered(["Lateral Movement", "Initial Access"]) is False


def test_attack_path_ranker(sample_events, sample_detections, sample_evidence):
    """Verify ranking and scoring of attack paths."""
    builder = AttackGraphBuilder()
    engine = AttackGraphEngine()
    reconstructor = PathReconstructor()
    ranker = AttackPathRanker()

    graph = builder.build_graph(sample_events, sample_detections, sample_evidence)
    engine.set_graph(graph)

    paths = reconstructor.reconstruct_paths(engine.get_nx_graph())
    ranked = ranker.rank_paths(paths, engine._nodes_map, engine._edges_map)
    assert len(ranked) == len(paths)
    assert ranked[0].path_rank > 0.0


def test_detectors(sample_events, sample_detections, sample_evidence):
    """Verify tactic-specific detectors."""
    builder = AttackGraphBuilder()
    graph = builder.build_graph(sample_events, sample_detections, sample_evidence)

    pack = AttackGraphKnowledgePack()
    pack.graph = graph

    lat_moves = pack.detect_lateral_movement()
    cred_access = pack.detect_credential_access()

    assert len(lat_moves) > 0
    assert len(cred_access) > 0


def test_query_service(sample_events, sample_detections, sample_evidence):
    """Verify complete search, trace, and compromised host listing query APIs."""
    pack = AttackGraphKnowledgePack()
    pack.initialize()
    pack.reconstruct(sample_events, sample_detections, sample_evidence)

    assert len(pack.query_service.get_attack_graph().nodes) > 0
    assert len(pack.query_service.get_attack_paths()) > 0
    assert "DESKTOP-1" in pack.query_service.get_compromised_hosts() or "DESKTOP-2" in pack.query_service.get_compromised_hosts()
    assert pack.query_service.get_root_cause() != "No incident candidate detected."


def test_exporters(sample_events, sample_detections, sample_evidence):
    """Verify formatting exporters to Mermaid, DOT, GEXF, GraphML, JSON, and Markdown formats."""
    pack = AttackGraphKnowledgePack()
    pack.initialize()
    pack.reconstruct(sample_events, sample_detections, sample_evidence)

    json_str = pack.exporter.export_json(pack.graph)
    dot_str = pack.exporter.export_dot(pack.graph)
    mermaid_str = pack.exporter.export_mermaid(pack.graph)
    graphml_str = pack.exporter.export_graphml(pack.engine.get_nx_graph())
    gexf_str = pack.exporter.export_gexf(pack.engine.get_nx_graph())
    md_str = pack.exporter.export_markdown_summary(pack.paths, pack.graph)

    assert "nodes" in json_str
    assert "digraph AttackGraph" in dot_str
    assert "graph TD" in mermaid_str
    assert "<graphml" in graphml_str
    assert "<gexf" in gexf_str
    assert "# Attack Graph Traversal Path Summary" in md_str


def test_statistics_and_validator(sample_events, sample_detections, sample_evidence):
    """Verify graph validation checks and statistics calculations."""
    pack = AttackGraphKnowledgePack()
    pack.initialize()
    pack.reconstruct(sample_events, sample_detections, sample_evidence)

    stats = pack.get_statistics()
    assert "node_statistics" in stats
    assert "edge_statistics" in stats
    assert "chain_statistics" in stats

    errors = pack.validate_contents()
    # Mock clean run should have 0 broken paths / structural errors
    assert len([e for e in errors if "broken" in e.lower() or "orphan" in e.lower()]) == 0
