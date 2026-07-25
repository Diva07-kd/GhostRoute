"""
GhostRoute — Unified Security Correlation Engine
=================================================
The central coordinator that ingests CanonicalEvents and partitions them into correlated Security Sessions.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from ghostroute.correlation.temporal_correlator import TemporalCorrelator
from ghostroute.correlation.identity_correlator import IdentityCorrelator
from ghostroute.correlation.network_correlator import NetworkCorrelator
from ghostroute.correlation.host_correlator import HostCorrelator
from ghostroute.correlation.campaign_correlator import CampaignCorrelator
from ghostroute.correlation.session_builder import SessionBuilder

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent
    from ghostroute.correlation.security_session import SecuritySession


class CorrelationEngine:
    """
    Main orchestrator for correlating CanonicalEvents into SecuritySessions.
    """

    def __init__(self, max_gap_seconds: float = 300.0):
        self.max_gap_seconds = max_gap_seconds

    def correlate(self, events: list[CanonicalEvent]) -> list[SecuritySession]:
        if not events:
            return []

        # Sort events chronologically
        sorted_events = sorted(events, key=lambda e: e.timestamp)

        # List of open sessions. Each is a dict:
        # { "events": list[CanonicalEvent], "has_identity": bool, "has_network": bool, "has_host": bool }
        sessions: list[dict] = []

        for e in sorted_events:
            placed = False
            # Check open sessions chronologically backwards
            for sess in reversed(sessions):
                last_event = sess["events"][-1]
                
                # 1. Temporal constraint
                if not TemporalCorrelator.are_within_window(last_event, e, self.max_gap_seconds):
                    continue

                # 1.5 Target host constraint (cannot merge different non-None destination hosts)
                if last_event.dst_entity is not None and e.dst_entity is not None:
                    if last_event.dst_entity != e.dst_entity:
                        continue

                # 1.6 Source host/user constraint (cannot merge different non-None source hosts/users)
                if last_event.src_entity is not None and e.src_entity is not None:
                    if last_event.src_entity != e.src_entity:
                        continue

                # 2. Relationship checks
                identity_match = IdentityCorrelator.are_related(last_event, e)
                network_match = NetworkCorrelator.are_related(last_event, e)
                host_match = HostCorrelator.are_related(last_event, e)
                campaign_match = CampaignCorrelator.share_campaign(last_event, e)

                if identity_match or network_match or host_match or campaign_match:
                    sess["events"].append(e)
                    if identity_match:
                        sess["has_identity"] = True
                    if network_match:
                        sess["has_network"] = True
                    if host_match:
                        sess["has_host"] = True
                    placed = True
                    break

            if not placed:
                # Create a new session
                sessions.append({
                    "events": [e],
                    "has_identity": False,
                    "has_network": False,
                    "has_host": False,
                })

        # Build final SecuritySession objects
        final_sessions = []
        for s in sessions:
            final_sessions.append(
                SessionBuilder.build_session(
                    events=s["events"],
                    has_identity=s["has_identity"],
                    has_network=s["has_network"],
                    has_host=s["has_host"],
                )
            )

        return final_sessions
