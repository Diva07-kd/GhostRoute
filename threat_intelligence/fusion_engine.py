"""
GhostRoute — Threat Intelligence Fusion Engine
================================================
Merges provider outputs, dedupes tags, resolves conflicts, and links CTI objects.
"""

from __future__ import annotations

import datetime
from typing import List, Set
from threat_intelligence.models import ThreatIntelRecord, ReputationScore, ThreatIndicator, IOCRelationship
from threat_intelligence.ioc_normalizer import IOCNormalizer
from threat_intelligence.risk_engine import RiskEngine
from threat_intelligence.threat_actor_mapper import ThreatActorMapper
from threat_intelligence.campaign_mapper import CampaignMapper
from threat_intelligence.malware_mapper import MalwareMapper


class FusionEngine:
    """
    Integrates multiple ReputationScores and resolves them to a unified profile.
    """

    def __init__(self) -> None:
        self.normalizer = IOCNormalizer()
        self.risk_engine = RiskEngine()
        self.actor_mapper = ThreatActorMapper()
        self.campaign_mapper = CampaignMapper()
        self.malware_mapper = MalwareMapper()

    def fuse_records(
        self,
        ioc_value: str,
        ioc_type: str,
        reputations: List[ReputationScore]
    ) -> ThreatIntelRecord:
        """Merge provider data and build a unified ThreatIntelRecord."""
        # 1. Aggregate source lists and tags
        providers = []
        tags: Set[str] = set()
        techniques: Set[str] = set()
        malware: Set[str] = set()
        actors: Set[str] = set()
        campaigns: Set[str] = set()

        for rep in reputations:
            providers.append(rep.provider)
            raw = rep.raw_response
            
            # Extract tags
            if "tags" in raw and isinstance(raw["tags"], list):
                tags.update(str(t).lower().strip() for t in raw["tags"])
            
            # Extract techniques
            if "techniques" in raw and isinstance(raw["techniques"], list):
                techniques.update(str(t).upper().strip() for t in raw["techniques"])
            if "technique_id" in raw:
                techniques.add(str(raw["technique_id"]).upper().strip())

            # Extract malware associations
            if "signature" in raw:
                malware.add(str(raw["signature"]).lower().strip())
            
            # Extract actor/group references
            if "groups" in raw and isinstance(raw["groups"], list):
                actors.update(str(g).lower().strip() for g in raw["groups"])
            
            # Extract pulse/campaign names
            pulse_info = raw.get("pulse_info", {})
            if isinstance(pulse_info, dict) and "pulses" in pulse_info:
                for pulse in pulse_info["pulses"]:
                    name = pulse.get("name", "")
                    if "apt" in name.lower():
                        actors.add(name.lower())
                    else:
                        campaigns.add(name.lower())

        # 2. Enrich from mappers using resolved techniques
        for tech in list(techniques):
            for actor in self.actor_mapper.find_by_technique(tech):
                actors.add(actor.name.lower())
            for camp in self.campaign_mapper.find_by_technique(tech):
                campaigns.add(camp.name.lower())
            for mal in self.malware_mapper.find_by_technique(tech):
                malware.add(mal.name.lower())

        # Resolve aliases using mappers to get standard names
        resolved_actors = []
        for act_name in list(actors):
            act_obj = self.actor_mapper.resolve_actor(act_name)
            if act_obj:
                resolved_actors.append(act_obj)
                # Propagate techniques from actor profile
                techniques.update(act_obj.techniques)

        resolved_campaigns = []
        for camp_name in list(campaigns):
            camp_obj = self.campaign_mapper.resolve_campaign(camp_name)
            if camp_obj:
                resolved_campaigns.append(camp_obj)
                techniques.update(camp_obj.techniques)

        resolved_malware = []
        for mal_name in list(malware):
            mal_obj = self.malware_mapper.resolve_malware(mal_name)
            if mal_obj:
                resolved_malware.append(mal_obj)
                techniques.update(mal_obj.techniques)

        # 3. Calculate scores using Risk Engine
        risk_score = self.risk_engine.calculate_ioc_risk(reputations)
        conf_details = self.risk_engine.calculate_confidences(reputations)
        confidence = conf_details["threat_confidence"]

        # If CISA KEV or explicit malware signature present, boost risk to high/max
        if any(rep.provider == "cisa_kev" for rep in reputations):
            risk_score = max(risk_score, 100.0)
            confidence = max(confidence, 100.0)
        elif resolved_malware:
            risk_score = max(risk_score, 90.0)

        # 4. Construct canonical indicator
        indicator = self.normalizer.create_indicator(
            value=ioc_value,
            ioc_type=ioc_type,
            confidence=confidence,
            risk_score=risk_score,
            source_providers=providers,
            tags=sorted(list(tags)),
            related_techniques=sorted(list(techniques)),
            related_malware=sorted(list(m.name for m in resolved_malware)),
            related_actors=sorted(list(a.name for a in resolved_actors)),
            related_campaigns=sorted(list(c.name for c in resolved_campaigns)),
        )

        # 5. Build STIX Relationships
        relationships = []
        for actor in resolved_actors:
            relationships.append(
                IOCRelationship(
                    source_ref=indicator.id,
                    target_ref=actor.id,
                    relationship_type="attributed-to",
                    description=f"IOC is attributed to threat actor {actor.name}."
                )
            )
        for camp in resolved_campaigns:
            relationships.append(
                IOCRelationship(
                    source_ref=indicator.id,
                    target_ref=camp.id,
                    relationship_type="indicates",
                    description=f"IOC indicates campaign {camp.name}."
                )
            )
        for mal in resolved_malware:
            relationships.append(
                IOCRelationship(
                    source_ref=indicator.id,
                    target_ref=mal.id,
                    relationship_type="indicates",
                    description=f"IOC indicates malware family {mal.name}."
                )
            )

        return ThreatIntelRecord(
            indicator=indicator,
            reputations=reputations,
            relationships=relationships
        )
