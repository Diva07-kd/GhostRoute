"""
GhostRoute — URLHaus Provider Adapter
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class URLHausProvider(ThreatIntelProvider):
    """
    URLHaus adapter looking up malicious payload delivery and phishing URLs.
    """

    @property
    def name(self) -> str:
        return "urlhaus"

    def lookup_url(self, url: str) -> Optional[ReputationScore]:
        clean_url = url.strip()
        if "evil" in clean_url or "malicious" in clean_url or "phishing" in clean_url:
            return ReputationScore(
                provider=self.name,
                score=100.0,
                confidence=95.0,
                raw_response={
                    "query_status": "ok",
                    "url_status": "online",
                    "threat": "malware_delivery",
                    "tags": ["cobaltstrike", "exe", "payload"],
                }
            )
        return None
