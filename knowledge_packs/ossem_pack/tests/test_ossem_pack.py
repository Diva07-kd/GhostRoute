"""
GhostRoute — Unit Tests for OSSEM Knowledge Pack
==================================================
Tests provider registrations, log mapping engine, canonical event building,
Pydantic CDM validation, autocomplete, query APIs, statistics, and JSON/CSV/YAML exports.
"""

from __future__ import annotations

from pathlib import Path
import pytest

from ghostroute.knowledge.models import PackMetadata, PackStatus
from knowledge_packs.ossem_pack.models import Event, Process, User, Network
from knowledge_packs.ossem_pack.pack import OssemKnowledgePack
from knowledge_packs.ossem_pack.parser.provider_registry import ProviderMetadata


@pytest.fixture
def ossem_pack() -> OssemKnowledgePack:
    metadata = PackMetadata(
        name="ossem_pack",
        title="OSSEM Telemetry Pack",
        description="Unified CDM definitions",
        version="1.0.0",
    )
    pack = OssemKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()
    return pack


def test_builtin_provider_registrations(ossem_pack: OssemKnowledgePack):
    # Verify standard providers are successfully registered
    assert ossem_pack.registry.lookup("windows") is not None
    assert ossem_pack.registry.lookup("sysmon") is not None
    assert ossem_pack.registry.lookup("zeek") is not None
    assert ossem_pack.registry.lookup("suricata") is not None
    assert ossem_pack.registry.lookup("cloudtrail") is not None


def test_field_mapping_and_canonical_building(ossem_pack: OssemKnowledgePack):
    # Sample Sysmon process creation event
    raw_sysmon_log = {
        "EventID": "1",
        "UtcTime": "2026-07-24T09:00:00.000Z",
        "Computer": "DC01",
        "User": "Administrator",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c whoami",
        "ProcessId": "4020",
        "ParentImage": "C:\\Windows\\explorer.exe",
        "ParentProcessId": "1200",
        "ProcessGuid": "{abcd-1234-5678}",
        "UnrecognizedVendorKey": "IgnoreMeButPreserveMe",
    }

    event = ossem_pack.normalize_log(raw_sysmon_log, "sysmon")

    # Verify Event root properties
    assert isinstance(event, Event)
    assert event.event_id is not None
    assert event.timestamp == "2026-07-24T09:00:00.000Z"
    assert event.provider == "sysmon"
    assert event.event_code == "1"

    # Verify nested Process entity
    assert isinstance(event.process, Process)
    assert event.process.path == "C:\\Windows\\System32\\cmd.exe"
    assert event.process.command_line == "cmd.exe /c whoami"
    assert event.process.id == "4020"
    assert event.process.parent_path == "C:\\Windows\\explorer.exe"
    assert event.process.parent_id == "1200"
    assert event.process.guid == "{abcd-1234-5678}"

    # Verify nested User entity
    assert isinstance(event.user, User)
    assert event.user.name == "Administrator"

    # Verify unmapped fields preservation
    assert "UnrecognizedVendorKey" in event.unmapped_fields
    assert event.unmapped_fields["UnrecognizedVendorKey"] == "IgnoreMeButPreserveMe"

    # Verify dynamic ATT&CK Data Component mappings linked from ATT&CK pack lookup
    assert event.attack_data_source == "Process"
    assert event.attack_data_component == "Process Creation"


def test_type_conversions(ossem_pack: OssemKnowledgePack):
    # Test casting port strings to integers
    raw_zeek_log = {
        "ts": "2026-07-24T09:10:00.000Z",
        "id.orig_h": "10.0.0.5",
        "id.orig_p": "49152",  # String
        "id.resp_h": "10.0.0.1",
        "id.resp_p": "443",    # String
        "proto": "tcp",
    }

    event = ossem_pack.normalize_log(raw_zeek_log, "zeek")
    assert isinstance(event.network, Network)
    assert event.network.source_ip == "10.0.0.5"
    assert event.network.source_port == 49152  # Cast to int
    assert event.network.dest_ip == "10.0.0.1"
    assert event.network.dest_port == 443      # Cast to int


def test_validator_and_errors(ossem_pack: OssemKnowledgePack):
    # Test validator with invalid custom provider configuration
    invalid_prov = ProviderMetadata(
        name="invalid_test_provider",
        log_type="test",
        field_mappings={
            "RawFieldA": "process.name",
            "RawFieldB": "process.name",            # Conflict: maps multiple fields to same target
            "RawFieldC": "invalid.dotted.target",  # Invalid OSSEM dotted key
        },
        type_conversions={
            "process.name": "unsupported_type",
        },
        default_values={},
        required_fields=["event_code"],
        attack_mappings={},
    )

    errors = ossem_pack.validator.validate_provider(invalid_prov)
    assert len(errors) > 0
    assert any("Conflicting field mappings" in err for err in errors)
    assert any("not a valid OSSEM CDM field" in err for err in errors)
    assert any("Unsupported type conversion" in err for err in errors)
    assert any("Missing required field" in err for err in errors)


def test_query_and_autocomplete(ossem_pack: OssemKnowledgePack):
    # Test query services
    field_meta = ossem_pack.query_service.get_field("process.command_line")
    assert field_meta is not None
    assert field_meta["entity"] == "process"

    # Search fields
    search_res = ossem_pack.query_service.search_fields("guid")
    assert len(search_res) >= 2  # process.guid, process.parent_guid

    # Autocomplete
    suggestions = ossem_pack.query_service.autocomplete("proc")
    assert len(suggestions) >= 1
    assert any(s["name"].startswith("process.") for s in suggestions)


def test_statistics_and_exporters(ossem_pack: OssemKnowledgePack):
    # Compile metrics
    stats = ossem_pack.stats_service.get_statistics()
    assert stats["total_providers"] == 7
    assert stats["overall_field_coverage_pct"] > 0.0

    # Test exports
    json_export = ossem_pack.export_json("statistics")
    assert "overall_field_coverage_pct" in json_export

    yaml_export = ossem_pack.export_yaml("providers")
    assert "windows:" in yaml_export

    csv_export = ossem_pack.export_csv("providers")
    assert "sysmon" in csv_export
