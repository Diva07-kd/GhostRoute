"""
GhostRoute — Unit Tests for Elastic Knowledge Pack
====================================================
Tests TOML/YAML parsing, rule dictionaries, relationship engine,
validators, query APIs, statistics, and JSON/CSV/YAML/MD exports.
"""

from __future__ import annotations

from pathlib import Path
import pytest

from ghostroute.knowledge.models import PackMetadata, PackStatus
from knowledge_packs.elastic.models import ElasticRule
from knowledge_packs.elastic.pack import ElasticKnowledgePack


@pytest.fixture
def sample_elastic_toml() -> str:
    return """
[rule]
rule_id = "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe"
name = "Suspicious Mshta Execution"
type = "eql"
description = "Detects mshta.exe execution command line patterns."
severity = "high"
risk_score = 73
index = ["winlogbeat-*", "logs-endpoint.events.*"]
query = '''
process where event.code : "1" and process.executable : "*\\\\mshta.exe" and process.args : "vbscript:*"
'''
tags = ["attack.defense_evasion"]

[[rule.threat]]
framework = "MITRE ATT&CK"
[rule.threat.tactic]
id = "TA0005"
name = "Defense Evasion"
reference = "https://attack.mitre.org/tactics/TA0005"
[[rule.threat.technique]]
id = "T1218"
name = "System Binary Proxy Execution"
reference = "https://attack.mitre.org/techniques/T1218"
[[rule.threat.technique.subtechnique]]
id = "T1218.005"
name = "Mshta"
reference = "https://attack.mitre.org/techniques/T1218/005"
"""


@pytest.fixture
def elastic_pack(sample_elastic_toml: str, tmp_path: Path) -> ElasticKnowledgePack:
    metadata = PackMetadata(
        name="elastic",
        title="Elastic Rules Pack",
        description="Scans and indexes Elastic rules",
        version="1.0.0",
    )
    pack = ElasticKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()

    # Ingest sample rule using loader
    rule_file = tmp_path / "mshta_execution.toml"
    rule_file.write_text(sample_elastic_toml, encoding="utf-8")
    
    pack.loader.load_rule_file(rule_file)
    pack.relationships._build_indexes()  # Rebuild index for newly added rule
    return pack


def test_rule_parsing_and_ingestion(elastic_pack: ElasticKnowledgePack):
    rule = elastic_pack.query_service.get_rule("5f6e8d12-32a1-4328-98e3-99bd00c8b9fe")
    assert rule is not None
    assert rule.name == "Suspicious Mshta Execution"
    assert rule.severity == "high"
    assert rule.risk_score == 73
    assert rule.rule_type == "eql"
    assert rule.query.language == "eql"
    assert "winlogbeat-*" in rule.index_patterns
    assert "T1218" in rule.attack_techniques
    assert "T1218.005" in rule.attack_techniques
    assert "Defense Evasion" in rule.attack_tactics


def test_query_filters_and_relationships(elastic_pack: ElasticKnowledgePack):
    # Test lookup by ATT&CK technique
    rules_attack = elastic_pack.query_service.find_by_attack("T1218")
    assert len(rules_attack) == 1
    assert rules_attack[0].id == "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe"

    # Test lookup by event ID
    rules_evt = elastic_pack.query_service.find_by_event("1")
    assert len(rules_evt) == 1

    # Test lookup by LOLBAS binary
    rules_lol = elastic_pack.query_service.find_by_lolbas("mshta.exe")
    assert len(rules_lol) == 1

    # Test lookup by OSSEM field mapping
    rules_ossem = elastic_pack.query_service.find_by_ossem_field("process.command_line")
    assert len(rules_ossem) == 1

    # Test lookup by severity level
    rules_lvl = elastic_pack.query_service.find_by_severity("high")
    assert len(rules_lvl) == 1

    # Test lookup by tag name
    rules_tag = elastic_pack.query_service.find_by_tag("attack.defense_evasion")
    assert len(rules_tag) == 1


def test_statistics_and_exports(elastic_pack: ElasticKnowledgePack):
    stats = elastic_pack.stats_service.get_statistics(relationships=elastic_pack.relationships)
    assert stats["total_rules"] == 1
    assert stats["rules_per_severity"]["high"] == 1
    assert "T1218" in stats["rules_per_attack_technique"]
    assert "mshta.exe" in stats["mapped_lolbas_binaries"]
    assert "process.command_line" in stats["mapped_ossem_fields"]

    # Test exports
    json_exp = elastic_pack.export_json("statistics")
    assert "total_rules" in json_exp

    yaml_exp = elastic_pack.export_yaml("rules")
    assert "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe:" in yaml_exp

    csv_exp = elastic_pack.export_csv("rules")
    assert "mshta" in csv_exp.lower()

    md_exp = elastic_pack.export_markdown()
    assert "# Elastic Rules Reference Dictionary" in md_exp
    assert "## Rule: Suspicious Mshta Execution" in md_exp


def test_validation_checks(elastic_pack: ElasticKnowledgePack):
    # Verify built-in events validate correctly
    val_errors = elastic_pack.validate_contents()
    assert len(val_errors) == 0

    # Verify validator flags invalid custom fields
    invalid_rule = ElasticRule(
        id="invalid",
        name="Invalid Test",
        description="",       # Missing
        severity="super_high",  # Invalid severity
        risk_score=999,      # Out of bounds
        rule_type="eql",
        query={
            "query": "",       # Missing
            "language": "invalid_lang" # Invalid language
        },
        index_patterns=[] # Missing index patterns
    )

    errors = elastic_pack.validator.validate_rule(invalid_rule)
    assert len(errors) > 0
    assert any("Invalid or missing Rule UUID" in err for err in errors)
    assert any("Missing description" in err for err in errors)
    assert any("invalid risk score" in err for err in errors)
    assert any("invalid severity level" in err for err in errors)
    assert any("Missing query script content" in err for err in errors)
    assert any("unsupported query language" in err for err in errors)
    assert any("Missing elastic index pattern" in err for err in errors)
