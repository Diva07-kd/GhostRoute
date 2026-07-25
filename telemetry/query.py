"""
GhostRoute — Telemetry Query Service
======================================
Exposes search, lookup, and correlation APIs for normalized events and entities.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from telemetry.models import CanonicalTelemetry, EntityReference, TimelineEvent, CorrelationGroup


class TelemetryQueryService:
    """
    Search and query API service for normalized telemetry.
    """

    def __init__(
        self,
        events: Dict[str, CanonicalTelemetry],
        entities: Dict[str, EntityReference],
        timeline: List[TimelineEvent],
        groups: List[CorrelationGroup],
    ) -> None:
        self.events = events
        self.entities = entities
        self.timeline = timeline
        self.groups = groups

    def get_event(self, event_id: str) -> Optional[CanonicalTelemetry]:
        return self.events.get(event_id.lower())

    def get_entity(self, identity: str) -> Optional[EntityReference]:
        return self.entities.get(identity.lower())

    def get_session(self, group_id: str) -> Optional[CorrelationGroup]:
        for g in self.groups:
            if g.id.lower() == group_id.lower():
                return g
        return None

    def get_timeline(self) -> List[TimelineEvent]:
        return self.timeline

    def find_by_host(self, hostname: str) -> List[CanonicalTelemetry]:
        results = []
        q = hostname.lower()
        for ev in self.events.values():
            if ev.host.lower() == q:
                results.append(ev)
        return results

    def find_by_user(self, username: str) -> List[CanonicalTelemetry]:
        results = []
        q = username.lower()
        for ev in self.events.values():
            if ev.user and ev.user.lower() == q:
                results.append(ev)
        return results

    def find_by_process(self, process_name: str) -> List[CanonicalTelemetry]:
        results = []
        q = process_name.lower()
        for ev in self.events.values():
            if ev.process_name and q in ev.process_name.lower():
                results.append(ev)
        return results

    def find_by_ip(self, ip_address: str) -> List[CanonicalTelemetry]:
        results = []
        q = ip_address.strip()
        for ev in self.events.values():
            if ev.source_ip == q or ev.dest_ip == q:
                results.append(ev)
        return results

    def find_by_hash(self, hash_value: str) -> List[CanonicalTelemetry]:
        results = []
        q = hash_value.lower().strip()
        for ev in self.events.values():
            if ev.hash_value and ev.hash_value.lower() == q:
                results.append(ev)
        return results

    def find_by_attack(self, technique_id: str) -> List[CanonicalTelemetry]:
        results = []
        q = technique_id.upper()
        for ev in self.events.values():
            if any(q == t.upper() for t in ev.mapped_techniques):
                results.append(ev)
        return results

    def find_by_detection(self, detection_id: str) -> List[CanonicalTelemetry]:
        results = []
        q = detection_id.lower()
        for ev in self.events.values():
            if ev.mapped_canonical_detection and ev.mapped_canonical_detection.lower() == q:
                results.append(ev)
        return results

    def find_by_time(self, start_time: str, end_time: str) -> List[CanonicalTelemetry]:
        results = []
        for ev in self.events.values():
            if start_time <= ev.timestamp <= end_time:
                results.append(ev)
        return results

    def find_related(self, event_id: str) -> List[CanonicalTelemetry]:
        target = self.get_event(event_id)
        if not target:
            return []

        results = []
        for ev in self.events.values():
            if ev.id.lower() == event_id.lower():
                continue
            # Matches same host or same PID execution tree
            if ev.host.lower() == target.host.lower():
                if ev.pid == target.ppid or ev.ppid == target.pid or ev.pid == target.pid:
                    results.append(ev)

        return results
