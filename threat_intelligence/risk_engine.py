"""
GhostRoute — Risk Engine
===========================
Calculates weighted IOC risk, attribution boosts, and overall entity risk scores.
"""

from __future__ import annotations

import yaml
from pathlib import Path
from typing import Any, Dict, List, Optional
from threat_intelligence.models import RiskProfile, ReputationScore, ThreatIndicator


class RiskEngine:
    """
    Computes overall risk ratings combining provider scores and attribution profiles.
    """

    def __init__(self, config_path: Optional[str] = None) -> None:
        self.weights = {
            "virustotal": 0.30,
            "abuseipdb": 0.20,
            "alienvault_otx": 0.20,
            "cisa_kev": 0.20,
            "urlhaus": 0.05,
            "malwarebazaar": 0.05
        }
        
        path = config_path or str(Path(__file__).parent / "config" / "risk_weights.yaml")
        if Path(path).exists():
            try:
                with open(path, encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                    if data and "weights" in data:
                        self.weights = {k.lower(): float(v) for k, v in data["weights"].items()}
            except Exception:
                pass

    def calculate_ioc_risk(self, reputations: List[ReputationScore]) -> float:
        """Calculate weighted score from active reputations."""
        if not reputations:
            return 0.0

        total_weight = 0.0
        weighted_score = 0.0

        for rep in reputations:
            name = rep.provider.lower()
            weight = self.weights.get(name, 0.10)  # Default weight for new providers
            weighted_score += rep.score * weight
            total_weight += weight

        if total_weight > 0:
            return min(weighted_score / total_weight, 100.0)
        return 0.0

    def calculate_overall_entity_risk(
        self,
        indicators: List[ThreatIndicator],
        reputations: List[ReputationScore],
        has_actors: bool = False,
        has_campaigns: bool = False,
        has_malware: bool = False,
    ) -> float:
        """
        Compute total risk index, factoring CTI database matches and actor linkages.
        """
        base_score = 0.0
        if indicators:
            base_score = max(ind.risk_score for ind in indicators)
        elif reputations:
            base_score = self.calculate_ioc_risk(reputations)

        # Attribution boosts
        boost = 0.0
        if has_actors:
            boost += 30.0
        if has_campaigns:
            boost += 25.0
        if has_malware:
            boost += 20.0

        return min(base_score + boost, 100.0)

    def calculate_confidences(self, reputations: List[ReputationScore]) -> Dict[str, float]:
        """Aggregate confidence scores across lookups."""
        if not reputations:
            return {
                "threat_confidence": 0.0,
                "malware_confidence": 0.0,
                "campaign_confidence": 0.0,
                "actor_confidence": 0.0,
            }

        avg_conf = sum(r.confidence for r in reputations) / len(reputations)
        return {
            "threat_confidence": avg_conf,
            "malware_confidence": 85.0 if any(r.provider == "malwarebazaar" for r in reputations) else 0.0,
            "campaign_confidence": 80.0 if any(r.provider == "alienvault_otx" for r in reputations) else 0.0,
            "actor_confidence": 90.0 if any("apt" in str(r.raw_response).lower() for r in reputations) else 0.0,
        }

    def calculate_composite_risk(
        self,
        reputations: List[ReputationScore],
        detection_confidence: float = 80.0,
        cvss: float = 0.0,
        epss: float = 0.0,
        cisa_kev: bool = False,
        has_actors: bool = False,
        has_malware: bool = False
    ) -> float:
        """
        Computes composite numerical risk score (0.0 to 100.0) combining:
        - Base reputations weighted score
        - Detection confidence
        - CVSS (out of 10) / EPSS (0 to 1)
        - CISA KEV (Known Exploited Vulnerabilities)
        - Attribution boosts (actors/malware)
        """
        base_reputation = self.calculate_ioc_risk(reputations)
        score = 0.4 * base_reputation + 0.2 * detection_confidence
        score += cvss * 2.0
        score += epss * 10.0
        if cisa_kev:
            score += 15.0
        if has_actors:
            score += 10.0
        if has_malware:
            score += 10.0
        return min(max(score, 0.0), 100.0)

    def map_to_tier(self, score: float) -> str:
        """Map composite score to qualitative tiers."""
        if score >= 90.0:
            return "Critical"
        elif score >= 70.0:
            return "High"
        elif score >= 40.0:
            return "Medium"
        return "Low"

