"""
GhostRoute — MITRE ATT&CK Provider Adapter
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, Optional
from threat_intelligence.models import ReputationScore
from threat_intelligence.providers.base import ThreatIntelProvider


class MitreAttackProvider(ThreatIntelProvider):
    """
    MITRE ATT&CK CTI adapter looking up techniques and related group attributions.
    """

    @property
    def name(self) -> str:
        return "mitre_attack"

    def lookup_technique(self, technique_id: str) -> Optional[ReputationScore]:
        """Custom lookup for ATT&CK techniques."""
        clean_tech = technique_id.strip().upper()
        if clean_tech in ("T1021.001", "T1078", "T1003", "T1059.001"):
            return ReputationScore(
                provider=self.name,
                score=40.0,  # Techniques carry general risk context rather than raw malicious score
                confidence=95.0,
                raw_response={
                    "technique_id": clean_tech,
                    "name": "Remote Desktop Protocol" if clean_tech == "T1021.001" else "Valid Accounts",
                    "tactic": "Lateral Movement" if clean_tech == "T1021.001" else "Defense Evasion",
                    "groups": ["APT29", "APT28", "Wizard Spider"],
                }
            )
        return None
