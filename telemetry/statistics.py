"""
GhostRoute — Telemetry Statistics Aggregator
===============================================
Compiles ingestion counts, correlation success rates, vendor distributions, and timelines.
"""

from __future__ import annotations

from typing import Dict, List, Any
from telemetry.models import CanonicalTelemetry, EntityReference, TimelineEvent, CorrelationGroup


class TelemetryStatisticsCalculator:
    """
    Compiles statistics and coverage metrics over the normalized telemetry database.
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

    def get_statistics(self) -> Dict[str, Any]:
        """Aggregate stats across all ingestion catalogs."""
        evs = list(self.events.values())

        vendor_dist: Dict[str, int] = {}
        tech_dist: Dict[str, int] = {}
        host_dist: Dict[str, int] = {}
        user_dist: Dict[str, int] = {}
        detection_dist: Dict[str, int] = {}

        for ev in evs:
            # Vendor
            vendor_dist[ev.vendor_source] = vendor_dist.get(ev.vendor_source, 0) + 1
            
            # Host & User
            host_dist[ev.host] = host_dist.get(ev.host, 0) + 1
            if ev.user:
                user_dist[ev.user] = user_dist.get(ev.user, 0) + 1
                
            # Techniques
            for tech in ev.mapped_techniques:
                tech_dist[tech] = tech_dist.get(tech, 0) + 1

            # Detection
            if ev.mapped_canonical_detection:
                det = ev.mapped_canonical_detection
                detection_dist[det] = detection_dist.get(det, 0) + 1

        # Success rate = percentage of events mapped to a correlation group of size > 1
        correlated_events = 0
        for group in self.groups:
            if len(group.event_ids) > 1:
                correlated_events += len(group.event_ids)

        success_rate = round((correlated_events / len(evs)) * 100, 2) if evs else 0.0

        return {
            "total_events": len(evs),
            "total_entities": len(self.entities),
            "total_sessions": len(self.groups),
            "total_timelines_count": len(self.timeline),
            "correlation_success_rate_pct": success_rate,
            "evidence_count": len(evs),  # One-to-one evidence baseline mapping
            "vendor_distribution": vendor_dist,
            "attack_coverage": tech_dist,
            "detection_coverage": detection_dist,
            "host_coverage": host_dist,
            "user_coverage": user_dist,
        }
