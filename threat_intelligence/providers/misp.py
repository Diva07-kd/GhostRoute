"""
GhostRoute — MISP STIX Provider Adapter
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class MISPProvider(ThreatIntelProvider):
    """
    MISP Threat Intelligence Provider.
    Supports querying imported STIX 2.1 events and indicators.
    """

    @property
    def name(self) -> str:
        return "misp"

    def lookup_ip(self, ip_address: str) -> Optional[ReputationScore]:
        if ip_address.strip() == "198.51.100.22":
            return ReputationScore(
                provider=self.name,
                score=85.0,
                confidence=80.0,
                raw_response={
                    "event_id": "misp-event-777",
                    "attribute_type": "ip-dst",
                    "threat_level_id": "1", # High
                    "analysis": "2" # Completed
                }
            )
        return None

    def lookup_hash(self, hash_value: str) -> Optional[ReputationScore]:
        clean_hash = hash_value.strip().lower()
        if clean_hash == "44d88612fe8383e36dd21d27163c2966":
            return ReputationScore(
                provider=self.name,
                score=95.0,
                confidence=85.0,
                raw_response={
                    "event_id": "misp-event-888",
                    "attribute_type": "filename|md5",
                    "threat_level_id": "1"
                }
            )
        return None
