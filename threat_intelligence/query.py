"""
GhostRoute — Threat Intelligence Query Service
=================================================
Exposes unified retrieval APIs for Indicators, Actors, Campaigns, and Malware.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from threat_intelligence.models import ThreatIntelRecord, ThreatIndicator, ThreatActor, Campaign, MalwareFamily, IOCRelationship


class ThreatIntelQueryService:
    """
    Search and query API layer for threat intelligence catalogs and relationships.
    """

    def __init__(
        self,
        records: Dict[str, ThreatIntelRecord],
        actors: Dict[str, ThreatActor],
        campaigns: Dict[str, Campaign],
        malware: Dict[str, MalwareFamily],
        relationships: List[IOCRelationship]
    ) -> None:
        self.records = records
        self.actors = actors
        self.campaigns = campaigns
        self.malware = malware
        self.relationships = relationships

    def get_indicator(self, indicator_id: str) -> Optional[ThreatIndicator]:
        """Lookup a ThreatIndicator by its STIX ID."""
        key = indicator_id.lower().strip()
        for rec in self.records.values():
            if rec.indicator.id.lower() == key:
                return rec.indicator
        return None

    def get_actor(self, actor_id: str) -> Optional[ThreatActor]:
        """Lookup a ThreatActor by its STIX ID."""
        return self.actors.get(actor_id)

    def get_campaign(self, campaign_id: str) -> Optional[Campaign]:
        """Lookup a Campaign by its STIX ID."""
        return self.campaigns.get(campaign_id)

    def get_malware(self, malware_id: str) -> Optional[MalwareFamily]:
        """Lookup a MalwareFamily by its STIX ID."""
        return self.malware.get(malware_id)

    def search(self, query_value: str) -> List[ThreatIntelRecord]:
        """Search resolved records by exact or partial matching indicator value."""
        clean = query_value.lower().strip()
        results = []
        for rec in self.records.values():
            if clean in rec.indicator.ioc_value.lower():
                results.append(rec)
        return results

    def find_by_hash(self, hash_val: str) -> List[ThreatIntelRecord]:
        """Find records matching a file hash."""
        clean = hash_val.lower().strip()
        results = []
        for rec in self.records.values():
            ind = rec.indicator
            if ind.ioc_type.upper() in ("HASH", "MD5", "SHA1", "SHA256") and ind.ioc_value.lower() == clean:
                results.append(rec)
        return results

    def find_by_ip(self, ip: str) -> List[ThreatIntelRecord]:
        """Find records matching an IP address."""
        clean = ip.lower().strip()
        results = []
        for rec in self.records.values():
            ind = rec.indicator
            if ind.ioc_type.upper() in ("IP", "IPV4", "IPV6") and ind.ioc_value.lower() == clean:
                results.append(rec)
        return results

    def find_by_domain(self, domain: str) -> List[ThreatIntelRecord]:
        """Find records matching a domain."""
        clean = domain.lower().strip()
        results = []
        for rec in self.records.values():
            ind = rec.indicator
            if ind.ioc_type.upper() == "DOMAIN" and ind.ioc_value.lower() == clean:
                results.append(rec)
        return results

    def find_by_url(self, url: str) -> List[ThreatIntelRecord]:
        """Find records matching a URL."""
        clean = url.lower().strip()
        results = []
        for rec in self.records.values():
            ind = rec.indicator
            if ind.ioc_type.upper() == "URL" and ind.ioc_value.lower() == clean:
                results.append(rec)
        return results

    def find_by_actor(self, actor_name: str) -> List[ThreatIntelRecord]:
        """Find records linked to a specific threat actor."""
        clean = actor_name.lower().strip()
        results = []
        for rec in self.records.values():
            ind = rec.indicator
            if any(clean in a.lower() for a in ind.related_actors):
                results.append(rec)
        return results

    def find_by_campaign(self, campaign_name: str) -> List[ThreatIntelRecord]:
        """Find records linked to a specific campaign."""
        clean = campaign_name.lower().strip()
        results = []
        for rec in self.records.values():
            ind = rec.indicator
            if any(clean in c.lower() for c in ind.related_campaigns):
                results.append(rec)
        return results

    def find_by_attack(self, technique_id: str) -> List[ThreatIntelRecord]:
        """Find records linked to a specific ATT&CK technique."""
        clean = technique_id.upper().strip()
        results = []
        for rec in self.records.values():
            if clean in rec.indicator.related_techniques:
                results.append(rec)
        return results

    def find_related(self, entity_id: str) -> List[ThreatIntelRecord]:
        """Find records related to a STIX ID via relationship edges."""
        key = entity_id.lower().strip()
        related_ids = set()

        for rel in self.relationships:
            if rel.source_ref.lower() == key:
                related_ids.add(rel.target_ref.lower())
            elif rel.target_ref.lower() == key:
                related_ids.add(rel.source_ref.lower())

        results = []
        for rec in self.records.values():
            ind = rec.indicator
            if ind.id.lower() in related_ids:
                results.append(rec)
        return results
