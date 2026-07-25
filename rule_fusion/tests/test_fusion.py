"""
GhostRoute — Unit Tests for Multi-Engine Semantic Rule Fusion
==============================================================
Tests Jaccard similarity metrics, confidence scoring, conflict resolution,
canonical builders, query services, statistics, and exports.
"""

from __future__ import annotations

import pytest
from ghostroute.knowledge.models import PackMetadata
from rule_fusion.models import CanonicalDetection
from rule_fusion.pack import RuleFusionKnowledgePack


class MockPack:
    """Mock Knowledge Pack exposing a catalog database dictionary."""
    def __init__(self, rules: List[Any], relationships: Any) -> None:
        self.dictionary = MockDictionary(rules)
        self.relationships = relationships


class MockDictionary:
    def __init__(self, rules: List[Any]) -> None:
        self.rules = rules

    def list_all_rules(self) -> List[Any]:
        return self.rules


class MockRelationships:
    def __init__(self, events: Dict[str, List[str]], lolbas: Dict[str, List[str]], ossem: Dict[str, List[str]]) -> None:
        self.events = events
        self.lolbas = lolbas
        self.ossem = ossem

    def get_events(self, rule_id: str) -> List[str]:
        return self.events.get(rule_id, [])

    def get_lolbas_binaries(self, rule_id: str) -> List[str]:
        return self.lolbas.get(rule_id, [])

    def get_ossem_fields(self, rule_id: str) -> List[str]:
        return self.ossem.get(rule_id, [])


# Mock rule classes representing each vendor model structure
class MockSigmaRule:
    def __init__(self, rid: str, title: str, description: str, level: str, logsource: Dict[str, str], techs: List[str], tactics: List[str]) -> None:
        self.id = rid
        self.title = title
        self.description = description
        self.level = level
        self.logsource = logsource
        self.attack_techniques = techs
        self.attack_tactics = tactics


class MockElasticRule:
    def __init__(self, rid: str, name: str, description: str, severity: str, risk_score: int, index: List[str], techs: List[str], tactics: List[str]) -> None:
        self.id = rid
        self.name = name
        self.description = description
        self.severity = severity
        self.risk_score = risk_score
        self.index_patterns = index
        self.attack_techniques = techs
        self.attack_tactics = tactics


class MockSplunkRule:
    def __init__(self, rid: str, name: str, description: str, severity: str, confidence: float, impact: float, datamodels: List[str], techs: List[str], tactics: List[str]) -> None:
        self.id = rid
        self.name = name
        self.description = description
        self.severity = severity
        self.stories = ["Suspicious Windows Executables"]
        self.author = "Splunk Core Team"
        self.data_models = datamodels
        self.attack_techniques = techs
        self.attack_tactics = tactics
        
        class Risk:
            def __init__(self, c: float, i: float) -> None:
                self.confidence = c
                self.impact = i
                self.risk_score = int(c * i / 100)
        self.risk = Risk(confidence, impact)


class MockSentinelRule:
    def __init__(self, rid: str, name: str, description: str, severity: str, connectors: List[str], entities: List[Any], techs: List[str], tactics: List[str]) -> None:
        self.id = rid
        self.name = name
        self.description = description
        self.severity = severity
        self.required_connectors = connectors
        self.entity_mappings = entities
        self.attack_techniques = techs
        self.attack_tactics = tactics


@pytest.fixture
def rule_fusion_pack() -> RuleFusionKnowledgePack:
    metadata = PackMetadata(
        name="rule_fusion",
        title="Rule Fusion Pack",
        description="Fuses multiple SIEM detection packs",
        version="1.0.0",
    )
    pack = RuleFusionKnowledgePack(metadata=metadata)
    assert pack.initialize()
    assert pack.load()
    return pack


def test_semantic_matching_and_fusion(rule_fusion_pack: RuleFusionKnowledgePack):
    # 1. Define mock rules
    sigma_rule = MockSigmaRule(
        rid="5f6e8d12-32a1-4328-98e3-99bd00c8b9fe",
        title="Suspicious Rundll32 JavaScript Load",
        description="Detects rundll32 loading javascript.",
        level="high",
        logsource={"product": "windows", "service": "sysmon"},
        techs=["T1218", "T1218.011"],
        tactics=["Defense Evasion"],
    )

    splunk_rule = MockSplunkRule(
        rid="7e2a9b4d-11c5-43bf-bd8a-88e200c9b9ee",
        name="Rundll32 Loading Scripting Code",
        description="Detects suspicious command line executions involving script code loaded via rundll32.exe.",
        severity="medium",
        confidence=80.0,
        impact=60.0,
        datamodels=["Endpoint"],
        techs=["T1218", "T1218.011"],
        tactics=["Defense Evasion"],
    )

    # 2. Define mock relationships
    sigma_rel = MockRelationships(
        events={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["1"]},
        lolbas={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["rundll32.exe"]},
        ossem={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["process.path", "process.command_line"]},
    )

    splunk_rel = MockRelationships(
        events={"7e2a9b4d-11c5-43bf-bd8a-88e200c9b9ee": ["1"]},
        lolbas={"7e2a9b4d-11c5-43bf-bd8a-88e200c9b9ee": ["rundll32.exe"]},
        ossem={"7e2a9b4d-11c5-43bf-bd8a-88e200c9b9ee": ["process.path", "process.command_line"]},
    )

    sigma_pack = MockPack([sigma_rule], sigma_rel)
    splunk_pack = MockPack([splunk_rule], splunk_rel)

    # 3. Execute fusion
    fused_detections = rule_fusion_pack.execute_fusion(
        sigma_pack=sigma_pack,
        splunk_pack=splunk_pack,
    )

    # Should consolidate the two rules into 1 Canonical Detection due to identical LOLBAS binary & ATT&CK techniques
    assert len(fused_detections) == 1
    canonical = fused_detections[0]
    
    assert canonical.severity == "high"  # High from Sigma resolved over Medium from Splunk
    assert "rundll32.exe" in canonical.telemetry.lolbas_binaries
    assert "process.path" in canonical.telemetry.ossem_fields
    assert len(canonical.sources) == 2
    assert canonical.confidence.overall_score > 80.0


def test_query_apis_and_filters(rule_fusion_pack: RuleFusionKnowledgePack):
    # Setup fused catalog in engine database
    sigma_rule = MockSigmaRule(
        rid="5f6e8d12-32a1-4328-98e3-99bd00c8b9fe",
        title="Suspicious Rundll32 JavaScript Load",
        description="Detects rundll32 loading javascript.",
        level="high",
        logsource={"product": "windows", "service": "sysmon"},
        techs=["T1218", "T1218.011"],
        tactics=["Defense Evasion"],
    )
    sigma_rel = MockRelationships(
        events={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["1"]},
        lolbas={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["rundll32.exe"]},
        ossem={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["process.path", "process.command_line"]},
    )
    sigma_pack = MockPack([sigma_rule], sigma_rel)

    rule_fusion_pack.execute_fusion(sigma_pack=sigma_pack)

    # Query lookup tests
    dets_attack = rule_fusion_pack.query_service.find_by_attack("T1218")
    assert len(dets_attack) == 1

    dets_lol = rule_fusion_pack.query_service.find_by_lolbas("rundll32.exe")
    assert len(dets_lol) == 1

    dets_evt = rule_fusion_pack.query_service.find_by_event("1")
    assert len(dets_evt) == 1

    dets_ossem = rule_fusion_pack.query_service.find_by_ossem("process.command_line")
    assert len(dets_ossem) == 1

    dets_vendor = rule_fusion_pack.query_service.find_by_vendor("sigma")
    assert len(dets_vendor) == 1


def test_statistics_and_exporters(rule_fusion_pack: RuleFusionKnowledgePack):
    sigma_rule = MockSigmaRule(
        rid="5f6e8d12-32a1-4328-98e3-99bd00c8b9fe",
        title="Suspicious Rundll32 JavaScript Load",
        description="Detects rundll32 loading javascript.",
        level="high",
        logsource={"product": "windows", "service": "sysmon"},
        techs=["T1218", "T1218.011"],
        tactics=["Defense Evasion"],
    )
    sigma_rel = MockRelationships(
        events={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["1"]},
        lolbas={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["rundll32.exe"]},
        ossem={"5f6e8d12-32a1-4328-98e3-99bd00c8b9fe": ["process.path", "process.command_line"]},
    )
    sigma_pack = MockPack([sigma_rule], sigma_rel)

    rule_fusion_pack.execute_fusion(sigma_pack=sigma_pack)

    stats = rule_fusion_pack.stats_service.get_statistics()
    assert stats["total_canonical_detections"] == 1
    assert stats["vendor_coverage"]["sigma"] == 1

    # Exports
    json_exp = rule_fusion_pack.export_json()
    assert "rundll32" in json_exp.lower()

    yaml_exp = rule_fusion_pack.export_yaml()
    assert "rundll32" in yaml_exp.lower()

    csv_exp = rule_fusion_pack.export_csv()
    assert "rundll32" in csv_exp.lower()

    md_exp = rule_fusion_pack.export_markdown()
    assert "# Canonical Detection Reference Dictionary" in md_exp
    assert "## Canonical Detection: Canonical LOLBAS Abuse Detection: rundll32.exe" in md_exp


def test_validation_checks(rule_fusion_pack: RuleFusionKnowledgePack):
    val_errors = rule_fusion_pack.validate_contents()
    assert len(val_errors) == 0
