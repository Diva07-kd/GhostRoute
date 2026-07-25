"""
GhostRoute — Threat Intelligence & IOC Enrichment Engine Unit Tests
=====================================================================
Validates normalization, provider lookups, caching, fusion, risk scoring,
attributions, relationships, graphing, STIX mapping, querying, exports, and statistics.
"""

from __future__ import annotations

import json
import pytest
import networkx as nx

from telemetry.models import CanonicalTelemetry
from threat_intelligence.models import (
    ThreatIndicator, ThreatActor, Campaign, MalwareFamily,
    ReputationScore, IOCRelationship, ThreatIntelRecord, ThreatEvidence
)
from threat_intelligence.ioc_normalizer import IOCNormalizer
from threat_intelligence.cache.ioc_cache import IOCCache
from threat_intelligence.cache.provider_cache import ProviderCache
from threat_intelligence.provider_registry import ProviderRegistry
from threat_intelligence.providers import register_all_providers
from threat_intelligence.reputation_engine import ReputationEngine
from threat_intelligence.risk_engine import RiskEngine
from threat_intelligence.fusion_engine import FusionEngine
from threat_intelligence.enrichment_engine import EnrichmentEngine
from threat_intelligence.relationship_builder import RelationshipBuilder
from threat_intelligence.graph_builder import ThreatGraphBuilder
from threat_intelligence.ioc_matcher import IOCMatcher
from threat_intelligence.threat_actor_mapper import ThreatActorMapper
from threat_intelligence.campaign_mapper import CampaignMapper
from threat_intelligence.malware_mapper import MalwareMapper
from threat_intelligence.stix_mapper import STIXMapper
from threat_intelligence.taxii_client import TaxiiClient
from threat_intelligence.query import ThreatIntelQueryService
from threat_intelligence.statistics import ThreatIntelStatisticsCalculator
from threat_intelligence.validators import ThreatIntelValidator
from threat_intelligence.export import ThreatIntelExporter
from threat_intelligence.pack import ThreatIntelKnowledgePack


def test_ioc_normalizer():
    """Verify IOC type auto-detection and case normalization."""
    norm = IOCNormalizer()
    
    # Auto-detection
    assert norm.detect_type("192.0.2.1") == "IPv4"
    assert norm.detect_type("2001:db8::1") == "IPv6"
    assert norm.detect_type("evil.com") == "Domain"
    assert norm.detect_type("https://evil.com/payload") == "URL"
    assert norm.detect_type("44d88612fe8383e36dd21d27163c2966") == "MD5"
    assert norm.detect_type("cf27db95f65bc7c5dfa82c4f6f827af7e9f3b1451f282470af6b71c26b9a8cf6") == "SHA256"
    assert norm.detect_type("HKLM\\Software\\Malware") == "Registry Key"
    assert norm.detect_type("malicious_svc") == "Service"
    assert norm.detect_type("beacon.exe") == "Process"
    
    # Case normalization
    assert norm.normalize_value("EVIL.COM", "Domain") == "evil.com"
    assert norm.normalize_value("44D88612FE8383E36DD21D27163C2966", "MD5") == "44d88612fe8383e36dd21d27163c2966"
    
    # Indicator creation
    ind = norm.create_indicator("1.2.3.4", "IPv4", confidence=90.0)
    assert ind.ioc_value == "1.2.3.4"
    assert ind.ioc_type == "IPv4"
    assert ind.confidence == 90.0
    assert ind.id.startswith("indicator--")


def test_caches():
    """Verify memory caches eviction and retrieval."""
    ioc_c = IOCCache(default_ttl=1)
    prov_c = ProviderCache(default_ttl=1)
    
    # Test setting and getting
    norm = IOCNormalizer()
    ind = norm.create_indicator("1.2.3.4", "IPv4")
    record = ThreatIntelRecord(indicator=ind)
    
    ioc_c.set("1.2.3.4", record)
    assert ioc_c.get("1.2.3.4") is not None
    assert ioc_c.size() == 1
    
    rep = ReputationScore(provider="virustotal", score=80.0, confidence=90.0)
    prov_c.set("virustotal", "1.2.3.4", rep)
    assert prov_c.get("virustotal", "1.2.3.4") is not None
    assert prov_c.size() == 1


def test_reputation_engine():
    """Verify score mapping scales across different feed formats."""
    rep_eng = ReputationEngine()
    
    # AbuseIPDB
    score_abuse = rep_eng.normalize_score("abuseipdb", {"abuseConfidenceScore": 75})
    assert score_abuse.score == 75.0
    
    # VirusTotal
    score_vt = rep_eng.normalize_score(
        "virustotal",
        {"last_analysis_stats": {"harmless": 20, "malicious": 80, "suspicious": 0}}
    )
    assert score_vt.score == 80.0
    
    # AlienVault
    score_otx = rep_eng.normalize_score("alienvault_otx", {"pulse_info": {"count": 4}})
    assert score_otx.score == 60.0


def test_risk_engine():
    """Verify weighted scoring calculations."""
    risk_eng = RiskEngine()
    
    reps = [
        ReputationScore(provider="virustotal", score=100.0, confidence=90.0),
        ReputationScore(provider="abuseipdb", score=50.0, confidence=80.0)
    ]
    
    # Weighted average: (100 * 0.3 + 50 * 0.2) / 0.5 = (30 + 10) / 0.5 = 80.0
    ioc_risk = risk_eng.calculate_ioc_risk(reps)
    assert ioc_risk == 80.0

    overall = risk_eng.calculate_overall_entity_risk(
        indicators=[], reputations=reps, has_actors=True, has_malware=True
    )
    # 80.0 + 30.0 (actor) + 20.0 (malware) = 130.0 (capped at 100.0)
    assert overall == 100.0


def test_mappers():
    """Verify actor, campaign, and malware resolving."""
    act_map = ThreatActorMapper()
    camp_map = CampaignMapper()
    mal_map = MalwareMapper()
    
    # Resolve aliases
    assert act_map.resolve_actor("cozy bear").name == "APT29"
    assert camp_map.resolve_campaign("solorigate").name == "SolarWinds Compromise"
    assert mal_map.resolve_malware("beacon").name == "Cobalt Strike"

    # Find by technique ID
    assert len(act_map.find_by_technique("T1078")) > 0
    assert len(camp_map.find_by_technique("T1078")) > 0
    assert len(mal_map.find_by_technique("T1021.001")) > 0


def test_fusion_and_enrichment():
    """Verify full enrichment and fusion pipeline."""
    pack = ThreatIntelKnowledgePack()
    pack.initialize()
    pack.load()
    
    # Enrich malicious IP
    record = pack.enrich_ioc("192.0.2.1", "IPv4")
    assert record is not None
    assert record.indicator.risk_score > 50.0
    assert "virustotal" in record.indicator.source_providers
    
    # Check relationships generated
    assert len(pack.relationships) > 0


def test_relationship_and_graph_builder():
    """Verify threat intelligence graph compilation."""
    pack = ThreatIntelKnowledgePack()
    pack.initialize()
    
    # Load some indicators
    pack.enrich_ioc("192.0.2.1", "IPv4")
    pack.enrich_ioc("malicious.com", "Domain")
    pack.enrich_ioc("cf27db95f65bc7c5dfa82c4f6f827af7e9f3b1451f282470af6b71c26b9a8cf6", "SHA256")
    
    graph = pack.build_threat_graph()
    assert isinstance(graph, nx.MultiDiGraph)
    assert graph.number_of_nodes() > 0
    
    # Verify indicator nodes are populated with STIX types
    nodes_data = dict(graph.nodes(data=True))
    indicator_nodes = [k for k, v in nodes_data.items() if v.get("node_type") == "indicator"]
    assert len(indicator_nodes) > 0


def test_ioc_matcher():
    """Verify matching telemetry events generates correct ThreatEvidence."""
    pack = ThreatIntelKnowledgePack()
    pack.initialize()
    
    # Seed known IOC
    pack.enrich_ioc("1.2.3.4", "IPv4")
    
    # Construct telemetry event
    from datetime import datetime, timezone
    event = CanonicalTelemetry(
        id="test-event-uuid",
        timestamp=datetime.now(timezone.utc).isoformat(),
        host="host-1",
        source_ip="1.2.3.4",
        dest_ip="8.8.8.8",
        vendor_source="sysmon"
    )
    
    evidences = pack.match_event(event)
    assert len(evidences) == 1
    assert evidences[0].evidence_type == "telemetry"
    assert evidences[0].indicator_id == pack.records["1.2.3.4"].indicator.id


def test_stix_and_taxii():
    """Verify STIX 2.1 mapping and TAXII client queries."""
    mapper = STIXMapper()
    pack = ThreatIntelKnowledgePack()
    pack.initialize()
    pack.enrich_ioc("1.2.3.4", "IPv4")
    
    # Export to STIX bundle
    bundle = mapper.to_stix_bundle(
        records=list(pack.records.values()),
        actors=list(pack.actors.values()),
        campaigns=list(pack.campaigns.values()),
        malware=list(pack.malware.values()),
        relationships=pack.relationships
    )
    
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) > 0
    
    # Import from STIX bundle
    inds, acts, camps, mals, rels = mapper.from_stix_bundle(bundle)
    assert len(inds) == 1
    assert inds[0].ioc_value == "1.2.3.4"

    # TAXII Client mock
    client = TaxiiClient(server_url="https://mock-taxii.local")
    colls = client.get_collections()
    assert len(colls) > 0
    
    objs = client.get_objects("col-1")
    assert objs["type"] == "bundle"


def test_query_and_statistics():
    """Verify queries and stats reporting."""
    pack = ThreatIntelKnowledgePack()
    pack.initialize()
    pack.enrich_ioc("1.2.3.4", "IPv4")
    
    # Queries
    results = pack.query_service.find_by_ip("1.2.3.4")
    assert len(results) == 1
    assert results[0].indicator.ioc_value == "1.2.3.4"
    
    # Stats
    stats = pack.get_statistics()
    assert stats.indicators_loaded == 1
    assert stats.threat_actors > 0


def test_validators_and_exports():
    """Verify validation engine and export capabilities."""
    pack = ThreatIntelKnowledgePack()
    pack.initialize()
    pack.enrich_ioc("1.2.3.4", "IPv4")
    
    # Validation
    errors = pack.validate_contents()
    assert len(errors) == 0  # Should be valid
    
    # Exporters
    json_data = pack.exporter.export_json(list(pack.records.values()))
    yaml_data = pack.exporter.export_yaml(list(pack.records.values()))
    csv_data = pack.exporter.export_csv(list(pack.records.values()))
    md_data = pack.exporter.export_markdown_table(list(pack.records.values()))
    
    assert json_data.startswith("[")
    assert "1.2.3.4" in yaml_data
    assert "ioc_value" in csv_data
    assert "| Indicator ID |" in md_data
