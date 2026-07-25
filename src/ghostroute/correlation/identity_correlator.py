"""
GhostRoute — Identity Correlator
================================
Matches events sharing the same user name, logon session, or cloud identities.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class IdentityCorrelator:
    """
    Evaluates identity linkage across CanonicalEvents.
    """

    @staticmethod
    def are_related(event_a: CanonicalEvent, event_b: CanonicalEvent) -> bool:
        # 1. Match by logon ID if present
        if event_a.logon_id and event_b.logon_id:
            if event_a.logon_id == event_b.logon_id:
                return True

        # 2. Match by user name (excluding service/system account noise if they don't match)
        user_a = event_a.extra.get("user") or event_a.extra.get("username")
        user_b = event_b.extra.get("user") or event_b.extra.get("username")
        if user_a and user_b:
            if user_a == user_b and user_a.lower() not in ("system", "network service", "local service"):
                return True

        # 3. Match Cloud Identity (Azure AD/AWS IAM)
        cloud_a = event_a.extra.get("cloud_identity") or event_a.extra.get("aws_arn")
        cloud_b = event_b.extra.get("cloud_identity") or event_b.extra.get("aws_arn")
        if cloud_a and cloud_b:
            if cloud_a == cloud_b:
                return True

        return False
