"""
GhostRoute — Threat Intelligence Statistics Calculator
=========================================================
Aggregates coverage metrics, confidence/risk spreads, and attribution counts.
"""

from __future__ import annotations

from typing import Dict, List
from threat_intelligence.models import EnrichmentStatistics, ThreatIntelRecord, ThreatActor, Campaign, MalwareFamily, ThreatEvidence


class ThreatIntelStatisticsCalculator:
    """
    Computes diagnostic coverage summaries for CTI database logs and observation alerts.
    """

    def __init__(
        self,
        records: Dict[str, ThreatIntelRecord],
        actors: Dict[str, ThreatActor],
        campaigns: Dict[str, Campaign],
        malware: Dict[str, MalwareFamily],
        relationships: List[Any],
        evidence: List[ThreatEvidence]
    ) -> None:
        self.records = records
        self.actors = actors
        self.campaigns = campaigns
        self.malware = malware
        self.relationships = relationships
        self.evidence = evidence

    def compile_statistics(self) -> EnrichmentStatistics:
        """Compile complete statistics summary across threat datasets."""
        total_indicators = len(self.records)
        total_actors = len(self.actors)
        total_campaigns = len(self.campaigns)
        total_malware = len(self.malware)

        # Matched vs Unmatched indicators
        matched_indicator_ids = {ev.indicator_id for ev in self.evidence}
        matched_count = 0
        for rec in self.records.values():
            if rec.indicator.id in matched_indicator_ids:
                matched_count += 1
        unmatched_count = max(total_indicators - matched_count, 0)

        # Provider distribution
        prov_dist: Dict[str, int] = {}
        for rec in self.records.values():
            for prov in rec.indicator.source_providers:
                prov_dist[prov] = prov_dist.get(prov, 0) + 1

        # ATT&CK Coverage
        tech_set = set()
        for rec in self.records.values():
            tech_set.update(rec.indicator.related_techniques)
        for actor in self.actors.values():
            tech_set.update(actor.techniques)
        for camp in self.campaigns.values():
            tech_set.update(camp.techniques)
        for mal in self.malware.values():
            tech_set.update(mal.techniques)

        # Risk distribution brackets
        risk_dist = {"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0}
        for rec in self.records.values():
            score = rec.indicator.risk_score
            if score <= 20:
                risk_dist["0-20"] += 1
            elif score <= 40:
                risk_dist["21-40"] += 1
            elif score <= 60:
                risk_dist["41-60"] += 1
            elif score <= 80:
                risk_dist["61-80"] += 1
            else:
                risk_dist["81-100"] += 1

        # Confidence distribution brackets
        conf_dist = {"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0}
        for rec in self.records.values():
            conf = rec.indicator.confidence
            if conf <= 20:
                conf_dist["0-20"] += 1
            elif conf <= 40:
                conf_dist["21-40"] += 1
            elif conf <= 60:
                conf_dist["41-60"] += 1
            elif conf <= 80:
                conf_dist["61-80"] += 1
            else:
                conf_dist["81-100"] += 1

        return EnrichmentStatistics(
            indicators_loaded=total_indicators,
            threat_actors=total_actors,
            campaigns=total_campaigns,
            malware_families=total_malware,
            matched_iocs=matched_count,
            unmatched_iocs=unmatched_count,
            provider_distribution=prov_dist,
            attack_coverage=sorted(list(tech_set)),
            risk_distribution=risk_dist,
            confidence_distribution=conf_dist,
        )
