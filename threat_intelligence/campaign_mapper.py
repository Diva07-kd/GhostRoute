"""
GhostRoute — Campaign Mapper
===============================
Maps tactical techniques and aliases to standardized Campaign profiles.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from threat_intelligence.models import Campaign


class CampaignMapper:
    """
    Groups Indicators and ATT&CK techniques under recognized operational campaigns.
    """

    def __init__(self) -> None:
        self._campaigns: Dict[str, Campaign] = {
            "solarwinds": Campaign(
                id="campaign--SolarWinds",
                name="SolarWinds Compromise",
                description="Supply-chain intrusion targeting SolarWinds Orion network management platform, leading to downstream compromised networks.",
                aliases=["UNC2527", "Solorigate", "Holiday Bear"],
                techniques=["T1078", "T1021.001"],
                first_seen="2020-03-01",
                last_seen="2020-12-15",
            ),
            "operation_wocao": Campaign(
                id="campaign--OperationWocao",
                name="Operation Wocao",
                description="Chinese-attributed campaign targeting government agencies, technology service providers, and aerospace entities.",
                aliases=["Wocao", "Operation Cloud Hopper Variant"],
                techniques=["T1003", "T1059.001"],
                first_seen="2018-05-01",
                last_seen="2019-10-30",
            )
        }

    def resolve_campaign(self, alias_or_name: str) -> Optional[Campaign]:
        """Resolve a campaign name or alias to a canonical Campaign profile."""
        clean = alias_or_name.lower().strip()
        if clean in self._campaigns:
            return self._campaigns[clean]

        for campaign in self._campaigns.values():
            if clean == campaign.name.lower():
                return campaign
            for alias in campaign.aliases:
                if clean == alias.lower():
                    return campaign
        return None

    def find_by_technique(self, technique_id: str) -> List[Campaign]:
        """Find campaigns associated with a specific ATT&CK technique."""
        clean_tech = technique_id.strip().upper()
        matched = []
        for campaign in self._campaigns.values():
            if clean_tech in campaign.techniques:
                matched.append(campaign)
        return matched

    def list_campaigns(self) -> List[Campaign]:
        """List all campaigns in the database."""
        return list(self._campaigns.values())
