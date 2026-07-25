"""
GhostRoute — Campaign Correlator
================================
Matches events belonging to the same attack campaign or logical attack path.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class CampaignCorrelator:
    """
    Evaluates campaign-level associations.
    """

    @staticmethod
    def share_campaign(event_a: CanonicalEvent, event_b: CanonicalEvent) -> bool:
        camp_a = event_a.extra.get("campaign_id") or event_a.extra.get("campaign")
        camp_b = event_b.extra.get("campaign_id") or event_b.extra.get("campaign")
        if camp_a and camp_b:
            return camp_a == camp_b
        return False
