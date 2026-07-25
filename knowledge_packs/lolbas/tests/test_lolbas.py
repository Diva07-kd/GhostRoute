"""
GhostRoute — Unit Tests for LOLBAS Knowledge Pack
==================================================
Tests binary catalog lookups, OSSEM/ATT&CK linkages, relationship builder,
validators, query APIs, statistics, and JSON/CSV/YAML/MD exports.
"""

from __future__ import annotations

import pytest

from ghostroute.knowledge.models import PackMetadata, PackStatus
from knowledge_packs.lolbas.models import LolbasEntry
from knowledge_packs.lolbas.pack import LolbasKnowledgePack


@pytest.fixture
def lolbas_pack() -> LolbasKnowledgePack:
    metadata = PackMetadata(
        name="lolbas",
        title="LOLBAS Pack",
        description="Catalog of Living-off-the-Land entries",
        version="1.0.0",
    )
    pack = LolbasKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()
    return pack


def test_binary_catalog_lookups(lolbas_pack: LolbasKnowledgePack):
    # Verify standard executables, scripts, and libraries exist and hold correct metadata
    certutil = lolbas_pack.query_service.get_binary("certutil.exe")
    assert certutil is not None
    assert certutil.display_name == "CertUtil Utility"
    assert certutil.type == "executable"
    assert "Download" in certutil.capabilities

    pubprn = lolbas_pack.query_service.get_binary("pubprn.vbs")
    assert pubprn is not None
    assert pubprn.type == "script"

    setupapi = lolbas_pack.query_service.get_binary("setupapi.dll")
    assert setupapi is not None
    assert setupapi.type == "library"


def test_ossem_and_attack_linkages(lolbas_pack: LolbasKnowledgePack):
    # Verify OSSEM mappings on certutil
    certutil = lolbas_pack.query_service.get_binary("certutil.exe")
    assert certutil is not None
    assert "CommandLine" in certutil.ossem.mapped_fields
    assert certutil.ossem.mapped_fields["CommandLine"] == "process.command_line"

    # Verify ATT&CK mappings on mshta
    mshta = lolbas_pack.query_service.get_binary("mshta.exe")
    assert mshta is not None
    assert "T1218.005" in mshta.attack.techniques
    assert "Defense Evasion" in mshta.attack.tactics
    assert mshta.attack.data_source == "Process"


def test_relationship_engine_bidirectional(lolbas_pack: LolbasKnowledgePack):
    # Forward lookup: Binary -> Capability
    caps = lolbas_pack.relationships.get_capabilities("certutil.exe")
    assert "download" in caps
    assert "defense evasion" in caps

    # Reverse lookup: Capability -> Binary
    binaries = lolbas_pack.relationships.get_binaries_for_capability("download")
    assert "certutil.exe" in binaries

    # Forward lookup: Binary -> Windows Event
    events = lolbas_pack.relationships.get_events("certutil.exe")
    assert "1" in events
    assert "4688" in events

    # Reverse lookup: Windows Event -> Binary
    binaries_evt = lolbas_pack.relationships.get_binaries_for_event("1")
    assert "certutil.exe" in binaries_evt
    assert "mshta.exe" in binaries_evt


def test_query_filters_and_autocomplete(lolbas_pack: LolbasKnowledgePack):
    # Test find by capability
    exec_tools = lolbas_pack.query_service.list_execution_tools()
    assert len(exec_tools) >= 3  # mshta, pubprn, setupapi
    assert any(b.name == "mshta.exe" for b in exec_tools)

    # Test find by attack technique
    t1218_tools = lolbas_pack.query_service.find_by_attack("T1218.011")
    assert len(t1218_tools) >= 2  # rundll32, setupapi

    # Test autocomplete suggestions
    suggs = lolbas_pack.query_service.autocomplete("cert")
    assert len(suggs) >= 1
    assert suggs[0]["id"] == "certutil.exe"


def test_statistics_and_exports(lolbas_pack: LolbasKnowledgePack):
    # Test statistics calculation
    stats = lolbas_pack.stats_service.get_statistics()
    assert stats["total_lolbins"] == 5
    assert stats["capability_distribution"]["download"] == 1
    assert stats["capability_distribution"]["execution"] == 4
    assert "T1105" in stats["mapped_attack_techniques"]

    # Test exports
    json_exp = lolbas_pack.export_json("statistics")
    assert "capability_distribution" in json_exp

    yaml_exp = lolbas_pack.export_yaml("binaries")
    assert "certutil.exe:" in yaml_exp

    csv_exp = lolbas_pack.export_csv("binaries")
    assert "certutil.exe" in csv_exp

    md_exp = lolbas_pack.export_markdown()
    assert "# Living-off-the-Land Binaries & DLLs (LOLBAS) Dictionary" in md_exp
    assert "## Binary: `certutil.exe`" in md_exp


def test_validation_checks(lolbas_pack: LolbasKnowledgePack):
    # Verify built-in events validate correctly without errors
    val_errors = lolbas_pack.validate_contents()
    assert len(val_errors) == 0

    # Verify validator flags invalid custom fields
    invalid_entry = LolbasEntry(
        name="invalid_tool",
        display_name="Invalid Tool",
        executable_path="",        # Missing
        type="executable",
        description="",            # Missing
        capabilities=["invalid_cap"],  # Invalid
        ossem={
            "mapped_fields": {},
        },
        attack={
            "techniques": [],
            "tactics": [],
            "data_source": "Process",
            "data_component": "Process Creation",
        }
    )

    errors = lolbas_pack.validator.validate_entry(invalid_entry)
    assert len(errors) > 0
    assert any("Missing typical executable path" in err for err in errors)
    assert any("Missing description" in err for err in errors)
    assert any("Declared with invalid capability" in err for err in errors)
    assert any("Missing command execution examples" in err for err in errors)
