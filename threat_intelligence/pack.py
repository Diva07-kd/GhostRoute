"""
GhostRoute — Threat Intelligence Knowledge Pack
=================================================
Coordinates ingest feeds, lookup databases, mapping components, query APIs,
and validation logic under the BaseKnowledgePack framework.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import structlog
import networkx as nx

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from threat_intelligence.models import ThreatIntelRecord, ThreatIndicator, ThreatActor, Campaign, MalwareFamily, IOCRelationship, ThreatEvidence
from threat_intelligence.provider_registry import ProviderRegistry
from threat_intelligence.cache.ioc_cache import IOCCache
from threat_intelligence.cache.provider_cache import ProviderCache
from threat_intelligence.enrichment_engine import EnrichmentEngine
from threat_intelligence.ioc_matcher import IOCMatcher
from threat_intelligence.relationship_builder import RelationshipBuilder
from threat_intelligence.graph_builder import ThreatGraphBuilder
from threat_intelligence.query import ThreatIntelQueryService
from threat_intelligence.statistics import ThreatIntelStatisticsCalculator
from threat_intelligence.validators import ThreatIntelValidator
from threat_intelligence.export import ThreatIntelExporter
from threat_intelligence.threat_actor_mapper import ThreatActorMapper
from threat_intelligence.campaign_mapper import CampaignMapper
from threat_intelligence.malware_mapper import MalwareMapper
from telemetry.models import CanonicalTelemetry

from threat_intelligence.threat_db import ThreatKnowledgeBase

log = structlog.get_logger(__name__)


class ThreatIntelKnowledgePack(BaseKnowledgePack):
    """
    Threat Intelligence Knowledge Pack managing CTI mapping and observable enrichment.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata: Optional[PackMetadata] = None
        
        # Initialize persistent SQLite KB
        self.kb = ThreatKnowledgeBase()

        self.registry = ProviderRegistry()
        from threat_intelligence.providers import register_all_providers
        register_all_providers(self.registry)

        self.ioc_cache = IOCCache()

        self.provider_cache = ProviderCache()
        
        self.enrichment_engine = EnrichmentEngine(
            registry=self.registry,
            ioc_cache=self.ioc_cache,
            provider_cache=self.provider_cache
        )
        self.matcher = IOCMatcher()
        self.relationship_builder = RelationshipBuilder()
        self.graph_builder = ThreatGraphBuilder()
        self.exporter = ThreatIntelExporter()
        self.validator = ThreatIntelValidator()

        # Database catalogs
        self.records: Dict[str, ThreatIntelRecord] = {}
        self.actors: Dict[str, ThreatActor] = {}
        self.campaigns: Dict[str, Campaign] = {}
        self.malware: Dict[str, MalwareFamily] = {}
        self.relationships: List[IOCRelationship] = []
        self.evidence: List[ThreatEvidence] = []

        # Query & Statistics Services
        self.query_service = ThreatIntelQueryService(
            records=self.records,
            actors=self.actors,
            campaigns=self.campaigns,
            malware=self.malware,
            relationships=self.relationships
        )
        self.stats_calculator = ThreatIntelStatisticsCalculator(
            records=self.records,
            actors=self.actors,
            campaigns=self.campaigns,
            malware=self.malware,
            relationships=self.relationships,
            evidence=self.evidence
        )

    @property
    def metadata(self) -> PackMetadata:
        if self._metadata is None:
            p_dir = self.pack_dir or Path(__file__).parent
            pack_json_path = p_dir / "pack.json"
            if pack_json_path.exists():
                with open(pack_json_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._metadata = PackMetadata(
                    name=data.get("name", "threat_intelligence"),
                    title=data.get("title", "Threat Intelligence Engine"),
                    description=data.get("description", ""),
                    version=data.get("version", "1.0.0"),
                    author=data.get("author", "GhostRoute Team"),
                    license=data.get("license", "Apache-2.0"),
                    supported_platforms=data.get("supported_platforms", ["windows"]),
                    supported_log_types=data.get("supported_log_types", ["evtx", "json"]),
                    priority=data.get("priority", 130),
                )
            else:
                self._metadata = PackMetadata(
                    name="threat_intelligence",
                    title="Threat Intelligence & IOC Enrichment Engine",
                    description="Multi-provider Threat Intelligence ingestion, caching, and risk scoring.",
                    version="1.0.0",
                    author="GhostRoute Core Team",
                    priority=130,
                )
        return self._metadata

    def initialize(self) -> bool:
        """Initialize CTI resources and load pre-seeded threat indicators."""
        self.kb.clear()
        self.records.clear()
        self.actors.clear()
        self.campaigns.clear()
        self.malware.clear()
        self.relationships.clear()
        self.evidence.clear()

        # Seed initial Threat Actor, Campaign, and Malware mapper objects
        actor_map = ThreatActorMapper()
        camp_map = CampaignMapper()
        mal_map = MalwareMapper()

        for a in actor_map.list_actors():
            self.kb.save_actor(a)
            self.actors[a.id] = a
        for c in camp_map.list_campaigns():
            self.kb.save_campaign(c)
            self.campaigns[c.id] = c
        for m in mal_map.list_malware():
            self.kb.save_malware(m)
            self.malware[m.id] = m


        # Seed initial Threat Indicators
        from threat_intelligence.ioc_normalizer import IOCNormalizer
        norm = IOCNormalizer()
        
        ind1 = norm.create_indicator("192.0.2.1", "IPv4", confidence=95.0)
        ind1 = ind1.model_copy(update={
            "related_malware": ["Cobalt Strike"],
            "related_actors": ["APT29"],
            "related_campaigns": ["SolarWinds Compromise"],
            "source_providers": ["threatfox", "virustotal"],
            "risk_score": 100.0
        })
        self.kb.save_indicator(ind1)
        
        ind2 = norm.create_indicator("evil.com", "Domain", confidence=90.0)
        ind2 = ind2.model_copy(update={
            "related_malware": ["SystemBC"],
            "related_actors": ["APT29"],
            "related_campaigns": ["SolarWinds Compromise"],
            "source_providers": ["threatfox"],
            "risk_score": 90.0
        })
        self.kb.save_indicator(ind2)
        
        self.kb.save_vulnerability("CVE-2021-44228", 10.0, 0.97, True, "Log4Shell RCE")

        log.info("threat_intel_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        """Load pack and compile baseline threat relationships."""
        self.records.clear()
        self.actors.clear()
        self.campaigns.clear()
        self.malware.clear()
        self.relationships.clear()

        with self.kb._get_connection() as conn:
            for row in conn.execute("SELECT * FROM threat_actors").fetchall():
                a = ThreatActor(
                    id=row["id"],
                    name=row["name"],
                    description=row["description"],
                    aliases=json.loads(row["aliases"] or "[]"),
                    techniques=json.loads(row["techniques"] or "[]"),
                    first_seen=row["first_seen"],
                    last_seen=row["last_seen"]
                )
                self.actors[a.id] = a
                
            for row in conn.execute("SELECT * FROM campaigns").fetchall():
                c = Campaign(
                    id=row["id"],
                    name=row["name"],
                    description=row["description"],
                    aliases=json.loads(row["aliases"] or "[]"),
                    techniques=json.loads(row["techniques"] or "[]"),
                    first_seen=row["first_seen"],
                    last_seen=row["last_seen"]
                )
                self.campaigns[c.id] = c

            for row in conn.execute("SELECT * FROM malware").fetchall():
                m = MalwareFamily(
                    id=row["id"],
                    name=row["name"],
                    description=row["description"],
                    aliases=json.loads(row["aliases"] or "[]"),
                    techniques=json.loads(row["techniques"] or "[]")
                )
                self.malware[m.id] = m

            for row in conn.execute("SELECT * FROM indicators").fetchall():
                ind = ThreatIndicator(
                    id=row["id"],
                    ioc_type=row["ioc_type"],
                    ioc_value=row["ioc_value"],
                    confidence=row["confidence"],
                    risk_score=row["risk_score"],
                    source_providers=json.loads(row["source_providers"] or "[]"),
                    first_seen=row["first_seen"],
                    last_seen=row["last_seen"],
                    last_updated=row["last_updated"],
                    expires=row["expires"],
                    ttl=row["ttl"],
                    tags=json.loads(row["tags"] or "[]"),
                    original_id=row["original_id"],
                    feed_version=row["feed_version"],
                    retrieved_time=row["retrieved_time"],
                    license=row["license"],
                    related_techniques=json.loads(row["related_techniques"] or "[]"),
                    related_malware=json.loads(row["related_malware"] or "[]"),
                    related_actors=json.loads(row["related_actors"] or "[]"),
                    related_campaigns=json.loads(row["related_campaigns"] or "[]")
                )
                self.records[ind.ioc_value.lower()] = ThreatIntelRecord(indicator=ind)

        self.rebuild_relationships()
        
        for rel in self.relationships:
            self.kb.save_relationship(rel)

        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        """Clear loaded threat records and release resources."""
        self.records.clear()
        self.relationships.clear()
        self.evidence.clear()
        self.status = PackStatus.UNLOADED
        return True


    def validate_contents(self) -> List[str]:
        """Audit the loaded dataset for broken targets or duplicates."""
        return self.validator.validate_all(
            records=self.records,
            actors=self.actors,
            campaigns=self.campaigns,
            malware=self.malware,
            relationships=self.relationships
        )

    def enrich_ioc(self, value: str, ioc_type: Optional[str] = None) -> Optional[ThreatIntelRecord]:
        """Perform lookup across feeds to enrich a specific observable value."""
        record = self.enrichment_engine.enrich_entity(value, ioc_type)
        if record:
            self.records[record.indicator.ioc_value.lower()] = record
            self.rebuild_relationships()
            # Update query bind references
            self.query_service.records = self.records
            self.stats_calculator.records = self.records
        return record

    def rebuild_relationships(self) -> None:
        """Rebuild the SRO mappings connecting all indicators and actors."""
        self.relationships = self.relationship_builder.build_relationships(
            records=list(self.records.values()),
            actor_list=list(self.actors.values()),
            campaign_list=list(self.campaigns.values()),
            malware_list=list(self.malware.values())
        )
        self.query_service.relationships = self.relationships
        self.stats_calculator.relationships = self.relationships

    def match_event(self, event: CanonicalTelemetry) -> List[ThreatEvidence]:
        """Match event fields to CTI indicators and record any evidence alerts."""
        matches = self.matcher.match_event(event, self.records)
        self.evidence.extend(matches)
        self.stats_calculator.evidence = self.evidence
        return matches

    def match_detections(self, detections: List[Any]) -> List[ThreatEvidence]:
        """Match detection techniques to CTI indicators."""
        matches = self.matcher.match_detections(detections, self.records)
        self.evidence.extend(matches)
        self.stats_calculator.evidence = self.evidence
        return matches

    def build_threat_graph(self) -> nx.MultiDiGraph:
        """Build directed MultiDiGraph containing all STIX nodes and observable linkages."""
        return self.graph_builder.build_threat_graph(
            records=list(self.records.values()),
            relationships=self.relationships,
            actors=list(self.actors.values()),
            campaigns=list(self.campaigns.values()),
            malware=list(self.malware.values())
        )

    def get_statistics(self) -> Any:
        """Aggregate stats across loaded indicators, matched IOCs, and providers."""
        return self.stats_calculator.compile_statistics()
