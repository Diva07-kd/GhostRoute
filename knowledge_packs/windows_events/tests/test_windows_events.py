"""
GhostRoute — Unit Tests for Windows Event Knowledge Pack
=========================================================
Tests event database initialization, lookups, OSSEM/ATT&CK linkages,
relationship builders, validators, query APIs, statistics, and JSON/CSV/YAML/MD exports.
"""

from __future__ import annotations

import pytest

from ghostroute.knowledge.models import PackMetadata, PackStatus
from knowledge_packs.windows_events.models import WindowsEventMetadata
from knowledge_packs.windows_events.pack import WindowsEventKnowledgePack


@pytest.fixture
def win_pack() -> WindowsEventKnowledgePack:
    metadata = PackMetadata(
        name="windows_events",
        title="Windows Event Pack",
        description="Database of Event IDs",
        version="1.0.0",
    )
    pack = WindowsEventKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()
    return pack


def test_event_database_lookups(win_pack: WindowsEventKnowledgePack):
    # Verify standard Security & Sysmon Event IDs exist and hold correct metadata
    e_4624 = win_pack.query_service.get_event("4624")
    assert e_4624 is not None
    assert e_4624.provider == "Microsoft-Windows-Security-Auditing"
    assert e_4624.channel == "Security"
    assert e_4624.severity == "Low"

    e_1 = win_pack.query_service.get_event("1")
    assert e_1 is not None
    assert e_1.provider == "Sysmon"
    assert e_1.category == "Process Creation"

    e_4104 = win_pack.query_service.get_event("4104")
    assert e_4104 is not None
    assert e_4104.provider == "PowerShell"


def test_ossem_and_attack_linkages(win_pack: WindowsEventKnowledgePack):
    # Verify OSSEM mappings on event
    e_4688 = win_pack.query_service.get_event("4688")
    assert e_4688 is not None
    assert e_4688.ossem.event_name == "process_creation"
    assert "NewProcessName" in e_4688.ossem.mapped_fields
    assert e_4688.ossem.mapped_fields["NewProcessName"] == "process.path"

    # Verify ATT&CK mappings on event
    assert e_4688.attack is not None
    assert "T1059" in e_4688.attack.techniques
    assert e_4688.attack.data_source == "Process"
    assert e_4688.attack.data_component == "Process Creation"


def test_relationship_engine_bidirectional(win_pack: WindowsEventKnowledgePack):
    # Forward lookup: Event -> Action
    act = win_pack.relationships.get_action_for_event("4624")
    assert act == "Logon Success"

    act_sysmon = win_pack.relationships.get_action_for_event("1")
    assert act_sysmon == "Process Creation (Sysmon)"

    # Reverse lookup: Action -> Event(s)
    events = win_pack.relationships.get_events_for_action("Process Creation")
    assert "4688" in events

    events_sysmon = win_pack.relationships.get_events_for_action("Process Creation (Sysmon)")
    assert "1" in events_sysmon


def test_query_filters_and_autocomplete(win_pack: WindowsEventKnowledgePack):
    # Test find by severity
    high_events = win_pack.query_service.find_by_severity("High")
    assert len(high_events) >= 2  # 1102, 1116
    assert any(e.event_id == "1102" for e in high_events)

    # Test find by attack technique
    t1059_events = win_pack.query_service.find_by_attack("T1059")
    assert len(t1059_events) >= 2  # 4688, 1

    # Test channel list wrappers
    security_list = win_pack.query_service.list_security_events()
    assert len(security_list) >= 5  # 4624, 4625, 4688, 1102, 4768, 4769, 5136

    # Test autocomplete suggestions
    suggs = win_pack.query_service.autocomplete("462")
    assert len(suggs) >= 2
    assert any(s["id"] == "4624" for s in suggs)


def test_statistics_and_exporters(win_pack: WindowsEventKnowledgePack):
    # Test statistics calculation
    stats = win_pack.stats_service.get_statistics()
    assert stats["total_windows_events"] == 15
    assert stats["security_events"] == 7
    assert stats["sysmon_events"] == 3
    assert stats["powershell_events"] == 1
    assert stats["defender_events"] == 1
    assert "T1059" in stats["mapped_attack_techniques"]

    # Test exports
    json_exp = win_pack.export_json("statistics")
    assert "security_events" in json_exp

    yaml_exp = win_pack.export_yaml("events")
    assert "'4624':" in yaml_exp

    csv_exp = win_pack.export_csv("events")
    assert "4624" in csv_exp

    md_exp = win_pack.export_markdown()
    assert "# Windows Event Reference Dictionary" in md_exp
    assert "## Event ID 4624" in md_exp


def test_validation_checks(win_pack: WindowsEventKnowledgePack):
    # Verify built-in events validate correctly without errors
    val_errors = win_pack.validate_contents()
    assert len(val_errors) == 0

    # Verify validator flags invalid custom fields
    invalid_event = WindowsEventMetadata(
        event_id="invalid_id",
        provider="Test",
        channel="InvalidChannel",
        category="Test",
        severity="SuperCritical",  # Invalid
        description="",            # Missing
        trigger_conditions="None",
        ossem={
            "event_name": "",      # Missing
        }
    )

    errors = win_pack.validator.validate_event(invalid_event)
    assert len(errors) > 0
    assert any("Invalid Event ID format" in err for err in errors)
    assert any("missing description" in err for err in errors)
    assert any("invalid severity level" in err for err in errors)
    assert any("invalid channel name" in err for err in errors)
    assert any("missing OSSEM event name" in err for err in errors)
