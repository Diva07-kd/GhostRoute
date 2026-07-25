"""
GhostRoute — Session Builder
============================
Coordinates individual components to compile and instantiate a correlated SecuritySession.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING
from ghostroute.correlation.security_session import SecuritySession
from ghostroute.correlation.confidence_aggregator import ConfidenceAggregator

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class SessionBuilder:
    """
    Orchestrates building a correlated SecuritySession.
    """

    @staticmethod
    def build_session(
        events: list[CanonicalEvent],
        has_identity: bool = False,
        has_network: bool = False,
        has_host: bool = False,
    ) -> SecuritySession:
        if not events:
            raise ValueError("Cannot build a session from empty events.")

        session_id = events[0].event_id

        # Determine user/host entities
        user = None
        host = None
        destination_host = None

        for e in events:
            if not user:
                user = e.extra.get("user") or e.extra.get("username")
                if not user and e.event_type.value in ("logon", "logon_failed", "kerberos_auth"):
                    user = e.src_entity
            if not host:
                host = e.extra.get("host") or e.extra.get("hostname")
                if not host and e.event_type.value in ("process_create", "network_connection"):
                    host = e.src_entity
            if not destination_host:
                destination_host = e.dst_entity

        if not host:
            host = events[0].src_entity

        # Generate human-readable explanation
        explanations = []
        if has_identity:
            explanations.append("Same identity (User/Logon ID)")
        if has_network:
            explanations.append("Same network endpoint/connection")
        if has_host:
            explanations.append("Same host environment/process tree")
        
        explanation_str = "Grouped by: " + " + ".join(explanations) if explanations else "Grouped by temporal window proximity"

        confidence = ConfidenceAggregator.compute_session_confidence(
            events=events,
            has_identity_match=has_identity,
            has_network_match=has_network,
            has_host_match=has_host,
        )

        return SecuritySession.build_from_events(
            session_id=session_id,
            events=events,
            user=user,
            host=host,
            destination_host=destination_host,
            confidence=confidence,
            explanation=explanation_str,
        )
