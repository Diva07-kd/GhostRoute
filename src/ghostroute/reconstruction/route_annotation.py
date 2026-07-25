"""
GhostRoute — Route Annotation Strategy
=======================================
Implements annotation strategies to reconstruct ground-truth attack routes
from canonical events across various datasets (GOAD, LANL, Mordor, EVTX, AIT-LDS).
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from ghostroute.reconstruction.route_builder import RouteBuilder

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent
    from ghostroute.reconstruction.attack_route_schema import AttackRoute


class RouteAnnotator:
    """
    Groups events into logical campaigns and constructs ground-truth AttackRoute objects.
    """

    @staticmethod
    def annotate_ground_truth_routes(
        events: list[CanonicalEvent],
        source_type: str,
    ) -> list[AttackRoute]:
        """
        Identify and compile ground truth campaign routes based on dataset specifics.
        """
        # Filter malicious events
        malicious_events = [
            e for e in events
            if (e.technique_label is not None and e.technique_label != "benign")
            or e.extra.get("is_malicious") is True
        ]

        if not malicious_events:
            return []

        # Sort chronologically
        malicious_events = sorted(malicious_events, key=lambda e: e.timestamp)

        # Dataset-specific grouping strategy
        campaigns: dict[str, list[CanonicalEvent]] = {}

        for e in malicious_events:
            # Check if event already has an explicit campaign ID
            camp_id = e.extra.get("campaign_id") or e.extra.get("campaign")
            if not camp_id:
                # Group by source type if not specified
                camp_id = f"CAMP-{source_type.upper()}-001"
            
            if camp_id not in campaigns:
                campaigns[camp_id] = []
            campaigns[camp_id].append(e)

        routes = []
        for camp_id, camp_events in campaigns.items():
            # Build route
            route = RouteBuilder.from_canonical_events(
                campaign_id=camp_id,
                events=camp_events,
                ground_truth_confidence=1.0,
                expected_final_target=camp_events[-1].dst_entity if camp_events[-1].dst_entity else None,
                expected_privilege_level="SYSTEM" if "priv" in str(camp_events) else "USER",
                expected_attack_outcome="Compromised",
            )
            routes.append(route)

        return routes
