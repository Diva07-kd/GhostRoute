"""
GhostRoute — Unit Tests for Microsoft Sentinel Knowledge Pack
===============================================================
Tests YAML parsing, rule dictionaries, relationship engine,
validators, query APIs, statistics, and JSON/CSV/YAML/MD exports.
"""

from __future__ import annotations

from pathlib import Path
import pytest

from ghostroute.knowledge.models import PackMetadata, PackStatus
from knowledge_packs.sentinel.models import SentinelRule
from knowledge_packs.sentinel.pack import SentinelKnowledgePack


@pytest.fixture
def sample_sentinel_rule_yaml() -> str:
    return """
id: "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe"
name: "Suspicious Setupapi Execution"
description: "Detects suspicious command lines using setupapi.dll."
severity: "high"
status: "experimental"
kind: "Scheduled"
queryFrequency: "1d"
queryPeriod: "1d"
query: |
  SecurityEvent
  | where EventID == 1 and ProcessName has "setupapi.dll"
  | project CommandLine, AccountName, Computer
relevantTechniques:
  - "T1218"
tactics:
  - "Defense Evasion"
entityMappings:
  - entityType: "Account"
    fieldMappings:
      - identifier: "Name"
        columnName: "AccountName"
  - entityType: "Host"
    fieldMappings:
      - identifier: "HostName"
        columnName: "Computer"
"""


@pytest.fixture
def sentinel_pack(
    sample_sentinel_rule_yaml: str,
    tmp_path: Path,
) -> SentinelKnowledgePack:
    metadata = PackMetadata(
        name="sentinel",
        title="Microsoft Sentinel Content Pack",
        description="Scans and indexes Microsoft Sentinel detections",
        version="1.0.0",
    )
    pack = SentinelKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()

    # Ingest sample rule using loader
    rule_file = tmp_path / "setupapi_execution.yaml"
    rule_file.write_text(sample_sentinel_rule_yaml, encoding="utf-8")
    pack.loader.load_rule_file(rule_file)

    # Rebuild index & register entities
    pack.relationships._build_indexes()
    for rule in pack.rule_dict.list_all_rules():
        pack.entity_dict.register_entities(rule.entity_mappings)

    return pack


def test_rule_parsing_and_ingestion(sentinel_pack: SentinelKnowledgePack):
    rule = sentinel_pack.query_service.get_rule("5f6e8d12-32a1-4328-98e3-99bd00c8b9fe")
    assert rule is not None
    assert rule.name == "Suspicious Setupapi Execution"
    assert rule.severity == "high"
    assert rule.rule_type == "Scheduled"
    assert "T1218" in rule.attack_techniques
    assert "Defense Evasion" in rule.attack_tactics
    assert len(rule.entity_mappings) == 2
    assert rule.entity_mappings[0].entity_type == "Account"
    assert rule.entity_mappings[0].field_mappings["Name"] == "AccountName"


def test_query_filters_and_relationships(sentinel_pack: SentinelKnowledgePack):
    # Test lookup by ATT&CK technique
    rules_attack = sentinel_pack.query_service.find_by_attack("T1218")
    assert len(rules_attack) == 1
    assert rules_attack[0].id == "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe"

    # Test lookup by tactic
    rules_tac = sentinel_pack.query_service.find_by_tactic("Defense Evasion")
    assert len(rules_tac) == 1

    # Test lookup by event ID
    rules_evt = sentinel_pack.query_service.find_by_event("1")
    assert len(rules_evt) == 1

    # Test lookup by LOLBAS binary
    rules_lol = sentinel_pack.query_service.find_by_lolbas("setupapi.dll")
    assert len(rules_lol) == 1

    # Test lookup by OSSEM field mapping
    rules_ossem = sentinel_pack.query_service.find_by_ossem("process.command_line")
    assert len(rules_ossem) == 1

    # Test lookup by Entity mapping
    rules_entity = sentinel_pack.query_service.find_by_entity("Account")
    assert len(rules_entity) == 1


def test_statistics_and_exports(sentinel_pack: SentinelKnowledgePack):
    stats = sentinel_pack.stats_service.get_statistics(relationships=sentinel_pack.relationships)
    assert stats["total_rules"] == 1
    assert stats["rules_per_severity"]["high"] == 1
    assert "T1218" in stats["rules_per_attack_technique"]
    assert "setupapi.dll" in stats["mapped_lolbas_binaries"]
    assert "process.command_line" in stats["mapped_ossem_fields"]

    # Test exports
    json_exp = sentinel_pack.export_json("statistics")
    assert "total_rules" in json_exp

    yaml_exp = sentinel_pack.export_yaml("rules")
    assert "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe:" in yaml_exp

    csv_exp = sentinel_pack.export_csv("rules")
    assert "setupapi" in csv_exp.lower()

    md_exp = sentinel_pack.export_markdown()
    assert "# Microsoft Sentinel Rules Reference Dictionary" in md_exp
    assert "## Rule: Suspicious Setupapi Execution" in md_exp


def test_validation_checks(sentinel_pack: SentinelKnowledgePack):
    # Verify built-in events validate correctly
    val_errors = sentinel_pack.validate_contents()
    assert len(val_errors) == 0

    # Verify validator flags invalid custom fields
    invalid_rule = SentinelRule(
        id="invalid",
        name="Invalid Test",
        description="",       # Missing
        severity="super_high",  # Invalid severity
        query={
            "query": "",       # Missing
        },
        entity_mappings=[] # Missing Entity Mapping
    )

    errors = sentinel_pack.validator.validate_rule(invalid_rule)
    assert len(errors) > 0
    assert any("Invalid or missing Rule UUID" in err for err in errors)
    assert any("Missing description" in err for err in errors)
    assert any("invalid severity level" in err for err in errors)
    assert any("Missing KQL query script" in err for err in errors)
    assert any("Missing Entity Mapping definition" in err for err in errors)
