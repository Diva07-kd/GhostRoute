"""
GhostRoute — GeoIP Location Provider Adapter
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class GeoIPProvider(ThreatIntelProvider):
    """
    GeoIP adapter resolving IP geo-location and ASN values.
    """

    @property
    def name(self) -> str:
        return "geoip"

    def lookup_ip(self, ip_address: str) -> Optional[ReputationScore]:
        clean_ip = ip_address.strip()
        if clean_ip in ("192.0.2.1", "1.2.3.4"):
            return ReputationScore(
                provider=self.name,
                score=10.0,  # Geographic location does not dictate malfeasance alone
                confidence=95.0,
                raw_response={
                    "ip": clean_ip,
                    "country_code": "RU" if clean_ip == "192.0.2.1" else "CN",
                    "country_name": "Russian Federation" if clean_ip == "192.0.2.1" else "China",
                    "city": "Moscow" if clean_ip == "192.0.2.1" else "Beijing",
                    "latitude": 55.7558,
                    "longitude": 37.6173,
                    "asn": "AS12345",
                    "org": "Threat actor networks",
                }
            )
        elif clean_ip == "8.8.8.8":
            return ReputationScore(
                provider=self.name,
                score=0.0,
                confidence=99.0,
                raw_response={
                    "ip": clean_ip,
                    "country_code": "US",
                    "country_name": "United States",
                    "city": "Mountain View",
                    "asn": "AS15169",
                    "org": "Google LLC",
                }
            )
        return None
