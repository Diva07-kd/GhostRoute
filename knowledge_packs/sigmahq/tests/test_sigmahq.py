"""
GhostRoute — Unit Tests for SigmaHQ Knowledge Pack
====================================================
Tests YAML parsing, rule dictionaries, relationship engine,
validators, query APIs, statistics, and JSON/CSV/YAML/MD exports.
"""

from __future__ import annotations

from pathlib import Path
import pytest

from ghostroute.knowledge.models import PackMetadata, PackStatus
from knowledge_packs.sigmahq.models import SigmaRule
from knowledge_packs.sigmahq.pack import SigmahqKnowledgePack


@pytest.fixture
def sample_sigma_yaml() -> str:
    return """
id: 5f6e8d12-32a1-4328-98e3-99bd00c8b9fe
title: Suspicious Certutil Download
status: experimental
description: Detects certutil.exe download command line executions.
author: GhostRoute Team
date: 2026-07-24
modified: 2026-07-24
level: high
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains:
      - '-urlcache'
      - 'http'
    EventID: 1
  condition: selection
falsepositives:
  - Administrative certificate requests
references:
  - https://lolbas-project.github.io/lolbas/Binaries/Certutil/
tags:
  - attack.t1105
  - attack.defense_evasion
"""


@pytest.fixture
def sigma_pack(sample_sigma_yaml: str, tmp_path: Path) -> SigmahqKnowledgePack:
    metadata = PackMetadata(
        name="sigmahq",
        title="SigmaHQ Rule Pack",
        description="Scans and indexes Sigma rules",
        version="1.0.0",
    )
    pack = SigmahqKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()

    # Ingest sample rule using loader
    rule_file = tmp_path / "certutil_download.yml"
    rule_file.write_text(sample_sigma_yaml, encoding="utf-8")
    
    pack.loader.load_rule_file(rule_file)
    pack.relationships._build_indexes()  # Rebuild index for newly added rule
    return pack


def test_rule_parsing_and_ingestion(sigma_pack: SigmahqKnowledgePack):
    rule = sigma_pack.query_service.get_rule("5f6e8d12-32a1-4328-98e3-99bd00c8b9fe")
    assert rule is not None
    assert rule.title == "Suspicious Certutil Download"
    assert rule.level == "high"
    assert rule.logsource.product == "windows"
    assert rule.logsource.service == "sysmon"
    assert "selection" in rule.detection.selections
    assert rule.detection.condition == "selection"
    assert "T1105" in rule.attack_techniques
    assert "Defense Evasion" in rule.attack_tactics


def test_query_filters_and_relationships(sigma_pack: SigmahqKnowledgePack):
    # Test lookup by ATT&CK technique
    rules_attack = sigma_pack.query_service.find_by_attack("T1105")
    assert len(rules_attack) == 1
    assert rules_attack[0].id == "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe"

    # Test lookup by event ID
    rules_evt = sigma_pack.query_service.find_by_event("1")
    assert len(rules_evt) == 1

    # Test lookup by LOLBAS binary
    rules_lol = sigma_pack.query_service.find_by_lolbas("certutil.exe")
    assert len(rules_lol) == 1

    # Test lookup by OSSEM field mapping
    rules_ossem = sigma_pack.query_service.find_by_ossem_field("process.command_line")
    assert len(rules_ossem) == 1

    # Test lookup by severity level
    rules_lvl = sigma_pack.query_service.find_by_level("high")
    assert len(rules_lvl) == 1

    # Test lookup by tag name
    rules_tag = sigma_pack.query_service.find_by_tag("attack.defense_evasion")
    assert len(rules_tag) == 1


def test_statistics_and_exports(sigma_pack: SigmahqKnowledgePack):
    stats = sigma_pack.stats_service.get_statistics(relationships=sigma_pack.relationships)
    assert stats["total_rules"] == 1
    assert stats["level_distribution"]["high"] == 1
    assert "T1105" in stats["mapped_attack_techniques"]
    assert "certutil.exe" in stats["mapped_lolbas_binaries"]
    assert "process.command_line" in stats["mapped_ossem_fields"]

    # Test exports
    json_exp = sigma_pack.export_json("statistics")
    assert "total_rules" in json_exp

    yaml_exp = sigma_pack.export_yaml("rules")
    assert "5f6e8d12-32a1-4328-98e3-99bd00c8b9fe:" in yaml_exp

    csv_exp = sigma_pack.export_csv("rules")
    assert "certutil" in csv_exp.lower()

    md_exp = sigma_pack.export_markdown()
    assert "# SigmaHQ Rules Reference Dictionary" in md_exp
    assert "## Rule: Suspicious Certutil Download" in md_exp


def test_validation_checks(sigma_pack: SigmahqKnowledgePack):
    # Verify built-in events validate correctly
    val_errors = sigma_pack.validate_contents()
    assert len(val_errors) == 0

    # Verify validator flags invalid custom fields
    invalid_rule = SigmaRule(
        id="invalid",
        title="Invalid Test",
        level="super_high",  # Invalid level
        status="active",      # Invalid status
        description="",       # Missing
        logsource={
            "product": None,
        },
        detection={
            "condition": "",   # Missing
        }
    )

    errors = sigma_pack.validator.validate_rule(invalid_rule)
    assert len(errors) > 0
    assert any("Invalid or missing Rule UUID" in err for err in errors)
    assert any("Missing description" in err for err in errors)
    assert any("Declared with invalid status" in err for err in errors)
    assert any("Declared with invalid level" in err for err in errors)
    assert any("Missing logsource specifications" in err for err in errors)
    assert any("Missing detection condition" in err for err in errors)
