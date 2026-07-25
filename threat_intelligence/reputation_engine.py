"""
GhostRoute — Reputation Engine
=================================
Maps and standardizes raw lookup scores from diverse threat intelligence feeds.
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore


class ReputationEngine:
    """
    Normalizes feed-specific raw telemetry into standard ReputationScore objects.
    """

    def normalize_score(self, provider: str, raw_response: Dict[str, Any]) -> ReputationScore:
        """Calculate standardized score and confidence based on vendor metrics."""
        prov = provider.lower()
        score = 0.0
        confidence = 50.0

        if prov == "abuseipdb":
            # Direct confidence score is the abuse percent
            score = float(raw_response.get("abuseConfidenceScore", 0))
            confidence = 90.0

        elif prov == "virustotal":
            # VT ratio: malicious / total * 100
            stats = raw_response.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            harmless = stats.get("harmless", 0)
            suspicious = stats.get("suspicious", 0)
            total = malicious + harmless + suspicious
            
            if total > 0:
                score = (malicious / total) * 100.0
                confidence = 95.0
            else:
                score = float(raw_response.get("reputation", 0))
                confidence = 80.0

        elif prov == "alienvault_otx":
            # Count pulse frequency: count * 15 (capped at 100)
            pulses = raw_response.get("pulse_info", {}).get("count", 0)
            score = min(pulses * 15.0, 100.0)
            confidence = 85.0

        elif prov == "urlhaus":
            # Status online = 100, offline = 50
            status = raw_response.get("url_status", "")
            score = 100.0 if status == "online" else 50.0
            confidence = 95.0

        elif prov == "malwarebazaar":
            # Direct binary signature presence
            status = raw_response.get("query_status", "")
            score = 100.0 if status == "ok" else 0.0
            confidence = 98.0

        elif prov == "cisa_kev":
            score = 100.0
            confidence = 100.0

        elif prov == "mitre_attack":
            score = 40.0
            confidence = 95.0

        elif prov in ("geoip", "whois", "passivedns"):
            # Informational / context-driven risk
            score = float(raw_response.get("score", 10.0))
            confidence = 90.0
            
        else:
            # Fallback
            score = float(raw_response.get("score", 50.0))
            confidence = 50.0

        import time
        from datetime import datetime, UTC
        return ReputationScore(
            provider=provider,
            score=score,
            confidence=confidence,
            raw_response=raw_response,
            retrieved_time=datetime.now(UTC).isoformat()
        )
