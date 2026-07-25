"""
GhostRoute — Passive DNS Provider Adapter
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class PassiveDnsProvider(ThreatIntelProvider):
    """
    Passive DNS adapter resolving historical IP-to-Domain mappings.
    """

    @property
    def name(self) -> str:
        return "passivedns"

    def lookup_domain(self, domain: str) -> Optional[ReputationScore]:
        clean_domain = domain.lower().strip()
        if clean_domain == "malicious.com":
            return ReputationScore(
                provider=self.name,
                score=30.0,
                confidence=85.0,
                raw_response={
                    "domain": clean_domain,
                    "records": [
                        {"type": "A", "rdata": "192.0.2.1", "first_seen": "2026-07-01", "last_seen": "2026-07-24"},
                        {"type": "A", "rdata": "1.2.3.4", "first_seen": "2026-06-01", "last_seen": "2026-06-30"},
                    ]
                }
            )
        return None

    def lookup_ip(self, ip_address: str) -> Optional[ReputationScore]:
        clean_ip = ip_address.strip()
        if clean_ip == "192.0.2.1":
            return ReputationScore(
                provider=self.name,
                score=30.0,
                confidence=85.0,
                raw_response={
                    "ip": clean_ip,
                    "records": [
                        {"type": "A", "domain": "malicious.com", "first_seen": "2026-07-01", "last_seen": "2026-07-24"},
                    ]
                }
            )
        return None
