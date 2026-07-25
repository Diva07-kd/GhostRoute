"""
GhostRoute — Incident Builder & Case Engine Unit Tests
=========================================================
Validates incident building, merging, timeline compilation, blast radius calculation,
RCA, recommendations, severity weights, report generator, query, validation, and exports.
"""

from __future__ import annotations

import json
import pytest
from telemetry.models import CanonicalTelemetry
from incident_builder.models import Incident, IncidentCase, AffectedAsset, ContainmentRecommendation, RemediationRecommendation
from incident_builder.incident_builder import IncidentBuilder
from incident_builder.incident_engine import IncidentCaseEngine
from incident_builder.incident_merger import IncidentMerger
from incident_builder.timeline_builder import IncidentTimelineBuilder
from incident_builder.evidence_collector import EvidenceCollector
from incident_builder.root_cause_engine import RootCauseEngine
from incident_builder.blast_radius import BlastRadiusEngine
from incident_builder.recommendation_engine import RecommendationEngine
from incident_builder.severity_engine import SeverityEngine
from incident_builder.risk_summary import RiskSummaryEngine
from incident_builder.report_generator import IncidentReportGenerator
from incident_builder.query import IncidentQueryService
from incident_builder.statistics import IncidentStatisticsCompiler
from incident_builder.validators import IncidentValidator
from incident_builder.export import IncidentExporter
from incident_builder.pack import IncidentBuilderKnowledgePack

from attack_graph.graph_builder import AttackGraphBuilder
from attack_graph.models import AttackChain, AttackPath, IncidentCandidate

# Mock objects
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


@pytest.fixture
def sample_data() -> dict:
    events = [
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
            vendor_source="Security"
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
        )
    ]

    detections = [
        MockDetection(
            id="det-1",
            name="PsExec Remote Execution Tool",
            rule_id="SIG-01",
            severity="high",
            techniques=["T1021.001"],
            event_id="evt-2"
        )
    ]

    evidence = [
        MockEvidence(
            id="evd-1",
            source="Sigma Rules",
            confidence=90.0,
            techniques=["T1021.001"],
            canonical_event_id="evt-2",
            timestamp="2026-07-24T12:05:00Z"
        )
    ]

    builder = AttackGraphBuilder()
    graph = builder.build_graph(events, detections, evidence)
    
    path = AttackPath(hops=["evt-1", "evt-2"], edges=["rel-1"], risk_score=75.0, path_rank=75.0)
    chain = AttackChain(stages=[], paths=[path])
    candidate = IncidentCandidate(score=75.0, attack_chains=[chain], compromised_hosts=["DESKTOP-1"], compromised_users=["Administrator"], root_cause="Initiated on DESKTOP-1")

    return {
        "events": events,
        "detections": detections,
        "evidence": evidence,
        "graph": graph,
        "chains": [chain],
        "candidates": [candidate]
    }


def test_incident_construction(sample_data):
    """Verify building of Incident from telemetry, graphs, and evidence."""
    builder = IncidentBuilder()
    incident = builder.build_incident(
        events=sample_data["events"],
        detections=sample_data["detections"],
        evidence=sample_data["evidence"],
        attack_graph=sample_data["graph"],
        chains=sample_data["chains"],
        candidates=sample_data["candidates"]
    )

    assert incident.title is not None
    assert incident.severity in ("critical", "high", "medium", "low")
    assert len(incident.evidence) > 0
    assert len(incident.timeline) > 0


def test_incident_case_management(sample_data):
    """Verify Case Management Engine status transitions, analyst assignment, and note updates."""
    pack = IncidentBuilderKnowledgePack()
    pack.initialize()
    pack.load()

    case = pack.build_case(
        events=sample_data["events"],
        detections=sample_data["detections"],
        evidence=sample_data["evidence"],
        attack_graph=sample_data["graph"],
        chains=sample_data["chains"],
        candidates=sample_data["candidates"]
    )

    assert case.assigned_analyst is None
    assert case.incident.status == "new"

    # Assign analyst
    assert pack.engine.assign_analyst(case.case_id, "SecOpsAnalyst") is True
    # Transition status
    assert pack.engine.transition_status(case.case_id, "in_progress") is True
    # Add note
    assert pack.engine.add_note(case.case_id, "Host isolation requested.") is True

    updated_case = pack.engine.get_case(case.case_id)
    assert updated_case.assigned_analyst == "SecOpsAnalyst"
    assert updated_case.incident.status == "in_progress"
    assert "Host isolation requested." in updated_case.notes
    assert len(updated_case.history) > 1


def test_incident_merger(sample_data):
    """Verify merging of overlapping incidents."""
    builder = IncidentBuilder()
    merger = IncidentMerger()

    inc1 = builder.build_incident(
        events=sample_data["events"],
        detections=sample_data["detections"],
        evidence=sample_data["evidence"],
        attack_graph=sample_data["graph"],
        chains=sample_data["chains"],
        candidates=sample_data["candidates"]
    )

    inc2 = builder.build_incident(
        events=sample_data["events"],
        detections=sample_data["detections"],
        evidence=sample_data["evidence"],
        attack_graph=sample_data["graph"],
        chains=sample_data["chains"],
        candidates=sample_data["candidates"]
    )

    assert merger.should_merge(inc1, inc2) is True
    merged = merger.merge_incidents(inc1, inc2)
    assert merged.incident_id == inc1.incident_id
    assert "Merged" in merged.title


def test_blast_radius_and_rca(sample_data):
    """Verify root cause determinations and blast radius estimation scopes."""
    rc_engine = RootCauseEngine()
    br_engine = BlastRadiusEngine()
    collector = EvidenceCollector()

    ev_items = collector.collect_evidence(sample_data["detections"], sample_data["evidence"])
    rc = rc_engine.analyze_root_cause(sample_data["candidates"][0], sample_data["graph"], ev_items)
    br = br_engine.calculate_blast_radius(sample_data["graph"])

    assert rc.first_compromised_host == "DESKTOP-1"
    assert rc.first_compromised_user == "Administrator"
    assert "DESKTOP-1" in br.affected_hosts
    assert "Administrator" in br.affected_users


def test_recommendations(sample_data):
    """Verify generation of containment and remediation directives."""
    engine = RecommendationEngine()
    containment, remediation = engine.generate_recommendations(sample_data["graph"])

    assert len(containment) > 0
    assert len(remediation) > 0
    assert any(c.action_type == "isolate_host" for c in containment)


def test_report_generator_and_exporters(sample_data):
    """Verify report layout builders and exporter formats (JSON, MD, HTML, PDF-ready dicts)."""
    builder = IncidentBuilder()
    exporter = IncidentExporter()
    incident = builder.build_incident(
        events=sample_data["events"],
        detections=sample_data["detections"],
        evidence=sample_data["evidence"],
        attack_graph=sample_data["graph"],
        chains=sample_data["chains"],
        candidates=sample_data["candidates"]
    )

    md_str = exporter.export_markdown(incident)
    html_str = exporter.export_html(incident)
    json_str = exporter.export_json(incident)
    pdf_dict = exporter.export_pdf_ready(incident)

    assert "EXECUTIVE INVESTIGATION REPORT" in md_str
    assert "<html>" in html_str
    assert "incident_id" in json_str
    assert "metadata" in pdf_dict
    assert "root_cause_analysis" in pdf_dict


def test_queries_statistics_and_validator(sample_data):
    """Verify search lookups, stats counters, and integrity validations."""
    pack = IncidentBuilderKnowledgePack()
    pack.initialize()
    pack.build_case(
        events=sample_data["events"],
        detections=sample_data["detections"],
        evidence=sample_data["evidence"],
        attack_graph=sample_data["graph"],
        chains=sample_data["chains"],
        candidates=sample_data["candidates"]
    )

    # Statistics
    stats = pack.get_statistics()
    assert "incident_statistics" in stats
    assert "blast_radius_statistics" in stats

    # Query APIs
    inc_list = pack.query_service.get_incidents()
    assert len(inc_list) == 1
    
    inc_id = inc_list[0].incident_id
    assert pack.query_service.get_incident(inc_id) is not None
    assert pack.query_service.get_root_cause(inc_id) is not None
    assert len(pack.query_service.get_containment_plan(inc_id)) > 0

    # Validators
    errors = pack.validate_contents()
    # Mock clean run should have 0 timeline or integrity discrepancies
    assert len(errors) == 0
