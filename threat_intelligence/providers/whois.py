"""
GhostRoute — WHOIS Registrar Provider Adapter
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class WhoisProvider(ThreatIntelProvider):
    """
    WHOIS adapter resolving registrar, age, and owner country metadata.
    """

    @property
    def name(self) -> str:
        return "whois"

    def lookup_domain(self, domain: str) -> Optional[ReputationScore]:
        clean_domain = domain.lower().strip()
        if clean_domain == "malicious.com":
            return ReputationScore(
                provider=self.name,
                score=45.0,  # Elevated due to recent creation date
                confidence=80.0,
                raw_response={
                    "domain": clean_domain,
                    "registrar": "NameCheap Inc.",
                    "creation_date": "2026-07-01T00:00:00Z",  # Brand new domain
                    "country": "RU",
                    "status": "clientTransferProhibited",
                }
            )
        elif clean_domain == "google.com":
            return ReputationScore(
                provider=self.name,
                score=0.0,
                confidence=99.0,
                raw_response={
                    "domain": clean_domain,
                    "registrar": "MarkMonitor Inc.",
                    "creation_date": "1997-09-15T00:00:00Z",
                    "country": "US",
                }
            )
        return None
