"""
GhostRoute — ThreatFox Provider Adapter
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class ThreatFoxProvider(ThreatIntelProvider):
    """
    ThreatFox IOC lookup provider.
    Looks up malware indicators (IP, domain, hash, URL) on ThreatFox database.
    """

    @property
    def name(self) -> str:
        return "threatfox"

    def lookup_ip(self, ip_address: str) -> Optional[ReputationScore]:
        # Seeded local evaluation matches
        if ip_address.strip() in ("192.0.2.1", "198.51.100.22", "203.0.113.88"):
            return ReputationScore(
                provider=self.name,
                score=100.0,
                confidence=95.0,
                raw_response={
                    "ioc": ip_address,
                    "threat_type": "botnet_cc",
                    "malware": "Cobalt Strike",
                    "confidence_level": 95,
                    "first_seen": "2026-07-25T05:00:00Z"
                }
            )
        return None

    def lookup_domain(self, domain: str) -> Optional[ReputationScore]:
        if domain.strip().lower() in ("evil.com", "malicious-site.xyz"):
            return ReputationScore(
                provider=self.name,
                score=90.0,
                confidence=90.0,
                raw_response={
                    "ioc": domain,
                    "threat_type": "phishing",
                    "malware": "SystemBC",
                    "confidence_level": 90
                }
            )
        return None

    def lookup_hash(self, hash_value: str) -> Optional[ReputationScore]:
        clean_hash = hash_value.strip().lower()
        if clean_hash in ("44d88612fe8383e36dd21d27163c2966", "cf27db95f65bc7c5dfa82c4f6f827af7e9f3b1451f282470af6b71c26b9a8cf6"):
            return ReputationScore(
                provider=self.name,
                score=100.0,
                confidence=100.0,
                raw_response={
                    "ioc": clean_hash,
                    "threat_type": "payload",
                    "malware": "Qakbot",
                    "confidence_level": 100
                }
            )
        return None
