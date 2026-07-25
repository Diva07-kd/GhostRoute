"""
GhostRoute — Host Correlator
============================
Matches events sharing process lineages, device IDs, MAC addresses, or container boundaries.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class HostCorrelator:
    """
    Evaluates host-level and process tree linkage across CanonicalEvents.
    """

    @staticmethod
    def are_related(event_a: CanonicalEvent, event_b: CanonicalEvent) -> bool:
        # 1. Match by host entity
        host_a = event_a.extra.get("host") or event_a.src_entity
        host_b = event_b.extra.get("host") or event_b.src_entity
        if host_a == host_b:
            # Check if there is process lineage (same parent process/PID)
            pid_a = event_a.extra.get("process_id") or event_a.extra.get("pid")
            ppid_b = event_b.extra.get("parent_process_id") or event_b.extra.get("ppid")
            if pid_a and ppid_b and pid_a == ppid_b:
                return True

            # Check if process names match
            if event_a.process_name and event_b.process_name:
                if event_a.process_name == event_b.process_name:
                    return True

        # 2. Match by Device ID / MAC Address / Container ID
        mac_a = event_a.extra.get("mac") or event_a.extra.get("device_id")
        mac_b = event_b.extra.get("mac") or event_b.extra.get("device_id")
        if mac_a and mac_b:
            if mac_a == mac_b:
                return True

        # 3. Match Kubernetes Pod / Namespace
        pod_a = event_a.extra.get("pod_id") or event_a.extra.get("kubernetes_pod")
        pod_b = event_b.extra.get("pod_id") or event_b.extra.get("kubernetes_pod")
        if pod_a and pod_b:
            if pod_a == pod_b:
                return True

        return False
