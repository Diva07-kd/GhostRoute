"""
GhostRoute — Threat Correlation & Bundle Generation
======================================================
Correlates alert observables against threat intelligence resources,
building cohesive attributions and multi-provider Risk Profiles.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from threat_intelligence.models import (
    ThreatIndicator, ThreatActor, Campaign, MalwareFamily, ReputationScore
)
from threat_intelligence.threat_db import ThreatKnowledgeBase


class ThreatBundle(BaseModel):
    """
    Consolidated reusable threat intelligence profile containing matched
    indicators, malware families, threat actors, campaigns, CVEs, and risk scores.
    """
    
    overall_risk: str = Field(..., description="Overall risk rating (Low, Medium, High, Critical)")
    risk_score: float = Field(..., description="Composite numerical risk score (0.0 to 100.0)")
    indicators: List[ThreatIndicator] = Field(default_factory=list)
    actors: List[ThreatActor] = Field(default_factory=list)
    campaigns: List[Campaign] = Field(default_factory=list)
    malware: List[MalwareFamily] = Field(default_factory=list)
    cves: List[Dict[str, Any]] = Field(default_factory=list)
    capecs: List[Dict[str, Any]] = Field(default_factory=list)
    matching_feeds_count: int = Field(default=0)

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class ThreatCorrelator:
    """
    Correlates alert events and telemetry back to the ThreatKnowledgeBase.
    Groups multiple observations and creates relationships.
    """

    def __init__(self, kb: ThreatKnowledgeBase) -> None:
        self.kb = kb

    def correlate_event(self, observed_values: List[str], detection_confidence: float = 80.0) -> ThreatBundle:
        """
        Scan observed values (IPs, domains, hashes, CVEs) and resolve to a single ThreatBundle.
        """
        indicators = []
        actors = []
        campaigns = []
        malware = []
        cves = []
        capecs = []
        providers = set()

        for val in observed_values:
            if not val:
                continue
            
            # 1. Indicator check
            ind = self.kb.get_indicator(val)
            if ind:
                indicators.append(ind)
                providers.update(ind.source_providers)
                
                # Check related malware
                for m_name in ind.related_malware:
                    m = self.kb.get_malware_by_name(m_name)
                    if m:
                        malware.append(m)
                
                # Check related actors
                for a_name in ind.related_actors:
                    a = self.kb.get_actor_by_name(a_name)
                    if a:
                        actors.append(a)
                        
                # Check related campaigns
                for c_name in ind.related_campaigns:
                    c = self.kb.get_campaign_by_name(c_name)
                    if c:
                        campaigns.append(c)

            # 2. CVE check
            if val.upper().startswith("CVE-"):
                cve = self.kb.get_vulnerability(val)
                if cve:
                    cves.append(cve)

        # Deduplicate while preserving order
        seen_ind = set()
        unique_indicators = [i for i in indicators if not (i.ioc_value in seen_ind or seen_ind.add(i.ioc_value))]
        
        seen_act = set()
        unique_actors = [a for a in actors if not (a.name in seen_act or seen_act.add(a.name))]
        
        seen_camp = set()
        unique_campaigns = [c for c in campaigns if not (c.name in seen_camp or seen_camp.add(c.name))]
        
        seen_mal = set()
        unique_malware = [m for m in malware if not (m.name in seen_mal or seen_mal.add(m.name))]

        # Let's perform risk calculations:
        from threat_intelligence.risk_engine import RiskEngine
        risk_eng = RiskEngine()
        
        reputations = []
        for ind in unique_indicators:
            for prov in ind.source_providers:
                reputations.append(ReputationScore(
                    provider=prov,
                    score=ind.risk_score,
                    confidence=ind.confidence
                ))
                
        cve_max_cvss = max([c["cvss"] for c in cves], default=0.0)
        cve_max_epss = max([c["epss"] for c in cves], default=0.0)
        cisa_kev_any = any([c["cisa_kev"] for c in cves])
        
        composite_score = risk_eng.calculate_composite_risk(
            reputations=reputations,
            detection_confidence=detection_confidence,
            cvss=cve_max_cvss,
            epss=cve_max_epss,
            cisa_kev=cisa_kev_any,
            has_actors=len(unique_actors) > 0,
            has_malware=len(unique_malware) > 0
        )
        
        risk_tier = risk_eng.map_to_tier(composite_score)
        
        return ThreatBundle(
            overall_risk=risk_tier,
            risk_score=composite_score,
            indicators=unique_indicators,
            actors=unique_actors,
            campaigns=unique_campaigns,
            malware=unique_malware,
            cves=cves,
            capecs=capecs,
            matching_feeds_count=len(providers)
        )
