"""
GhostRoute — Unit Tests for Splunk Knowledge Pack
===================================================
Tests YAML parsing, rule dictionaries, relationship engine,
validators, query APIs, statistics, and JSON/CSV/YAML/MD exports.
"""

from __future__ import annotations

from pathlib import Path
import pytest

from ghostroute.knowledge.models import PackMetadata, PackStatus
from knowledge_packs.splunk.models import SplunkRule, SplunkStory
from knowledge_packs.splunk.pack import SplunkKnowledgePack


@pytest.fixture
def sample_splunk_rule_yaml() -> str:
    return """
id: "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe"
name: "Suspicious Rundll32 Execution"
description: "Detects suspicious command lines using rundll32.exe."
author: "GhostRoute Team"
version: 2
date: "2026-07-24"
status: "production"
search: '`sysmon` EventID=1 Image="*\\\\rundll32.exe" CommandLine="*javascript:*" | table CommandLine'
how_to_investigate: "Investigate child processes of rundll32.exe."
false_positives: ["Legitimate scripts executing via rundll32."]
references: ["https://attack.mitre.org/techniques/T1218/011"]
tags:
  severity: "high"
  confidence: 80
  impact: 70
  analytic_story:
    - "Suspicious Windows Executables"
  mitre_attack_id:
    - "T1218"
    - "T1218.011"
  kill_chain_phases:
    - "Defense Evasion"
  data_model: ["Endpoint"]
  required_fields: ["Image", "CommandLine"]
"""


@pytest.fixture
def sample_splunk_story_yaml() -> str:
    return """
name: "Suspicious Windows Executables"
description: "Analytic Story tracking misuse of standard administrative binary proxies."
category:
  - "Abuse"
references:
  - "https://lolbas-project.github.io"
detections:
  - "Suspicious Rundll32 Execution"
"""


@pytest.fixture
def splunk_pack(
    sample_splunk_rule_yaml: str,
    sample_splunk_story_yaml: str,
    tmp_path: Path,
) -> SplunkKnowledgePack:
    metadata = PackMetadata(
        name="splunk",
        title="Splunk Content Pack",
        description="Scans and indexes Splunk detections",
        version="1.0.0",
    )
    pack = SplunkKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()

    # Load Story first
    story_file = tmp_path / "suspicious_executables.yaml"
    story_file.write_text(sample_splunk_story_yaml, encoding="utf-8")
    pack.loader.load_rule_file(story_file)

    # Ingest sample rule using loader
    rule_file = tmp_path / "rundll32_execution.yaml"
    rule_file.write_text(sample_splunk_rule_yaml, encoding="utf-8")
    pack.loader.load_rule_file(rule_file)

    # Rebuild index
    pack.relationships._build_indexes()
    return pack


def test_rule_parsing_and_ingestion(splunk_pack: SplunkKnowledgePack):
    rule = splunk_pack.query_service.get_rule("5f6e8d12-32a1-4328-98e3-99bd00c8b9fe")
    assert rule is not None
    assert rule.name == "Suspicious Rundll32 Execution"
    assert rule.severity == "high"
    assert rule.author == "GhostRoute Team"
    assert rule.risk.impact == 70
    assert rule.risk.confidence == 80
    assert rule.risk.risk_score == 56  # 80 * 70 / 100
    assert "Suspicious Windows Executables" in rule.stories
    assert "T1218" in rule.attack_techniques
    assert "T1218.011" in rule.attack_techniques
    assert "Defense Evasion" in rule.attack_tactics

    story = splunk_pack.query_service.get_story("Suspicious Windows Executables")
    assert story is not None
    assert story.name == "Suspicious Windows Executables"
    assert "Suspicious Rundll32 Execution" in story.detection_names


def test_query_filters_and_relationships(splunk_pack: SplunkKnowledgePack):
    # Test lookup by ATT&CK technique
    rules_attack = splunk_pack.query_service.find_by_attack("T1218")
    assert len(rules_attack) == 1
    assert rules_attack[0].id == "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe"

    # Test lookup by tactic
    rules_tac = splunk_pack.query_service.find_by_tactic("Defense Evasion")
    assert len(rules_tac) == 1

    # Test lookup by event ID
    rules_evt = splunk_pack.query_service.find_by_event("1")
    assert len(rules_evt) == 1

    # Test lookup by LOLBAS binary
    rules_lol = splunk_pack.query_service.find_by_lolbas("rundll32.exe")
    assert len(rules_lol) == 1

    # Test lookup by OSSEM field mapping
    rules_ossem = splunk_pack.query_service.find_by_ossem("process.command_line")
    assert len(rules_ossem) == 1

    # Test lookup by Analytic Story
    rules_story = splunk_pack.query_service.find_by_story("Suspicious Windows Executables")
    assert len(rules_story) == 1


def test_statistics_and_exports(splunk_pack: SplunkKnowledgePack):
    stats = splunk_pack.stats_service.get_statistics(relationships=splunk_pack.relationships)
    assert stats["total_rules"] == 1
    assert stats["total_stories"] == 1
    assert stats["rules_per_severity"]["high"] == 1
    assert "T1218" in stats["rules_per_attack_technique"]
    assert "rundll32.exe" in stats["mapped_lolbas_binaries"]
    assert "process.command_line" in stats["mapped_ossem_fields"]

    # Test exports
    json_exp = splunk_pack.export_json("statistics")
    assert "total_rules" in json_exp

    yaml_exp = splunk_pack.export_yaml("rules")
    assert "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe:" in yaml_exp

    csv_exp = splunk_pack.export_csv("rules")
    assert "rundll32" in csv_exp.lower()

    md_exp = splunk_pack.export_markdown()
    assert "# Splunk Content Rules Reference Dictionary" in md_exp
    assert "## Rule: Suspicious Rundll32 Execution" in md_exp


def test_validation_checks(splunk_pack: SplunkKnowledgePack):
    # Verify built-in events validate correctly
    val_errors = splunk_pack.validate_contents()
    assert len(val_errors) == 0

    # Verify validator flags invalid custom fields
    invalid_rule = SplunkRule(
        id="invalid",
        name="Invalid Test",
        description="",       # Missing
        author="Unknown",
        severity="super_high",  # Invalid severity
        risk={
            "risk_score": 999,      # Out of bounds
            "impact": 50,
            "confidence": 50,
        },
        search={
            "query": "",       # Missing
        },
        stories=[] # Missing Analytic Story
    )

    errors = splunk_pack.validator.validate_rule(invalid_rule)
    assert len(errors) > 0
    assert any("Invalid or missing Rule UUID" in err for err in errors)
    assert any("Missing description" in err for err in errors)
    assert any("invalid risk score" in err for err in errors)
    assert any("invalid severity level" in err for err in errors)
    assert any("Missing SPL search query" in err for err in errors)
    assert any("Missing Analytic Story mapping" in err for err in errors)
