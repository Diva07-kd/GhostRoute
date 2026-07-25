"""
GhostRoute — Network Correlator
===============================
Matches events sharing same IP addresses, subnet interfaces, or network-centric sessions.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class NetworkCorrelator:
    """
    Evaluates network linkages across CanonicalEvents.
    """

    @staticmethod
    def are_related(event_a: CanonicalEvent, event_b: CanonicalEvent) -> bool:
        # 1. Match by exact destination host/IP connection
        if event_a.dst_entity and event_b.dst_entity:
            if event_a.dst_entity == event_b.dst_entity:
                return True

        # 2. Match by source IP/host
        if event_a.src_entity == event_b.src_entity:
            return True

        # 3. Match SMB/RDP session keys if annotated
        smb_a = event_a.extra.get("smb_session") or event_a.extra.get("rdp_session")
        smb_b = event_b.extra.get("smb_session") or event_b.extra.get("rdp_session")
        if smb_a and smb_b:
            if smb_a == smb_b:
                return True

        return False
