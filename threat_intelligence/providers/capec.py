"""
GhostRoute — MITRE CAPEC Provider Adapter
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class CAPECProvider(ThreatIntelProvider):
    """
    CAPEC (Common Attack Pattern Enumeration and Classification) Provider.
    Maps CAPEC patterns to MITRE ATT&CK techniques.
    """

    @property
    def name(self) -> str:
        return "capec"

    def lookup_capec(self, capec_id: str) -> Optional[Dict[str, Any]]:
        clean_id = capec_id.strip().upper()
        # Mock CAPEC database mappings
        capec_map = {
            "CAPEC-115": {
                "name": "Disclosing Memory Sectors",
                "description": "An attacker targets specific memory regions to extract critical information.",
                "techniques": ["T1003.001", "T1003.002"]
            },
            "CAPEC-169": {
                "name": "Footprinting",
                "description": "Gathering details about a target's infrastructure.",
                "techniques": ["T1046", "T1595"]
            },
            "CAPEC-63": {
                "name": "Cross-Site Scripting",
                "description": "Injecting malicious scripts into trusted websites.",
                "techniques": ["T1059.007"]
            }
        }
        return capec_map.get(clean_id)
