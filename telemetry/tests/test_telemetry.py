"""
GhostRoute — Unit Tests for Telemetry Normalization & Event Correlation
========================================================================
Tests normalization, entity resolution, session hierarchies, chronological timelines,
evidence grouping, trust boundary scoring, query services, and exporters.
"""

from __future__ import annotations

import pytest
from ghostroute.knowledge.models import PackMetadata
from telemetry.models import CanonicalTelemetry, TelemetryEvidence
from telemetry.pack import TelemetryKnowledgePack


@pytest.fixture
def telemetry_pack() -> TelemetryKnowledgePack:
    metadata = PackMetadata(
        name="telemetry",
        title="Telemetry Normalization Pack",
        description="Fuses and correlates event telemetry",
        version="1.0.0",
    )
    pack = TelemetryKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()
    return pack


def test_telemetry_normalization_and_entity_resolution(telemetry_pack: TelemetryKnowledgePack):
    # Mock Sysmon Event ID 1 (Process creation)
    raw_event = {
        "timestamp": "2026-07-24T12:00:00Z",
        "Computer": "DESKTOP-GHOST",
        "AccountName": "DomainAdmin",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c start",
        "ProcessId": 1024,
        "ParentProcessId": 512,
        "EventID": 1,
        "techniques": ["T1059.003"],
    }

    event = telemetry_pack.ingest_raw_event(raw_event, "sysmon")
    assert event is not None
    assert event.host == "DESKTOP-GHOST"
    assert event.user == "DomainAdmin"
    assert event.process_name == "cmd.exe"
    assert event.pid == 1024
    assert event.ppid == 512
    assert "T1059.003" in event.mapped_techniques

    # Check Entity Resolution
    host_entity = telemetry_pack.query_service.get_entity("host:desktop-ghost")
    assert host_entity is not None
    assert host_entity.attributes["hostname"] == "desktop-ghost"

    user_entity = telemetry_pack.query_service.get_entity("user:domainadmin")
    assert user_entity is not None
    assert user_entity.attributes["username"] == "domainadmin"


def test_correlation_engine_and_timeline_builder(telemetry_pack: TelemetryKnowledgePack):
    # Ingest Parent Process Start
    parent_raw = {
        "timestamp": "2026-07-24T12:00:00Z",
        "Computer": "DESKTOP-GHOST",
        "AccountName": "DomainAdmin",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "ProcessId": 512,
        "ParentProcessId": 256,
        "EventID": 1,
    }
    # Ingest Child Process Start (abusing mshta.exe)
    child_raw = {
        "timestamp": "2026-07-24T12:00:05Z",
        "Computer": "DESKTOP-GHOST",
        "AccountName": "DomainAdmin",
        "Image": "C:\\Windows\\System32\\mshta.exe",
        "ProcessId": 1024,
        "ParentProcessId": 512,
        "EventID": 1,
        "techniques": ["T1218.005"],
        "canonical_detection_id": "canonical-detection-mshta-uuid",
    }

    telemetry_pack.ingest_raw_event(parent_raw, "sysmon")
    telemetry_pack.ingest_raw_event(child_raw, "sysmon")

    # Check Correlation Group
    assert len(telemetry_pack.groups) == 1
    group = telemetry_pack.groups[0]
    assert len(group.event_ids) == 2
    assert "T1218.005" in group.techniques
    assert group.confidence == 85.0

    # Check Timeline Builder
    timeline = telemetry_pack.query_service.get_timeline()
    assert len(timeline) == 2
    assert timeline[0].entity_name == "cmd.exe"
    assert timeline[1].entity_name == "mshta.exe"
    assert timeline[1].action == "process_created"
    assert timeline[1].detection_name == "canonical-detection-mshta-uuid"


def test_session_tracking_and_evidence_generation(telemetry_pack: TelemetryKnowledgePack):
    parent_raw = {
        "timestamp": "2026-07-24T12:00:00Z",
        "Computer": "DESKTOP-GHOST",
        "AccountName": "DomainAdmin",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "ProcessId": 512,
        "ParentProcessId": 256,
        "EventID": 1,
    }
    child_raw = {
        "timestamp": "2026-07-24T12:00:05Z",
        "Computer": "DESKTOP-GHOST",
        "AccountName": "DomainAdmin",
        "Image": "C:\\Windows\\System32\\mshta.exe",
        "ProcessId": 1024,
        "ParentProcessId": 512,
        "EventID": 1,
    }

    ev_parent = telemetry_pack.ingest_raw_event(parent_raw, "sysmon")
    ev_child = telemetry_pack.ingest_raw_event(child_raw, "sysmon")

    # Check Process Trees hierarchy
    roots = telemetry_pack.session_tracker.build_process_trees(list(telemetry_pack.events.values()))
    assert len(roots) == 1
    root = roots[0]
    assert root.pid == 512
    assert len(root.children) == 1
    assert root.children[0].pid == 1024

    # Check Evidence Generation
    evidence = telemetry_pack.evidence_builder.build_evidence(ev_child)
    assert evidence.telemetry_source == "sysmon"
    assert len(evidence.entities) > 0


def test_statistics_exporters_and_validators(telemetry_pack: TelemetryKnowledgePack):
    raw_event = {
        "timestamp": "2026-07-24T12:00:00Z",
        "Computer": "DESKTOP-GHOST",
        "AccountName": "DomainAdmin",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c start",
        "ProcessId": 1024,
        "ParentProcessId": 512,
        "EventID": 1,
        "techniques": ["T1059.003"],
    }
    telemetry_pack.ingest_raw_event(raw_event, "sysmon")

    stats = telemetry_pack.stats_service.get_statistics()
    assert stats["total_events"] == 1
    assert stats["vendor_distribution"]["sysmon"] == 1

    # Check Exporters
    json_exp = telemetry_pack.export_json()
    assert "desktop-ghost" in json_exp.lower()

    yaml_exp = telemetry_pack.export_yaml()
    assert "desktop-ghost" in yaml_exp.lower()

    csv_exp = telemetry_pack.export_csv()
    assert "desktop-ghost" in csv_exp.lower()

    md_exp = telemetry_pack.export_markdown()
    assert "# Canonical Incident Chronological Timeline" in md_exp
    assert "cmd.exe" in md_exp.lower()

    # Check Validators
    val_errors = telemetry_pack.validate_contents()
    assert len(val_errors) == 0
