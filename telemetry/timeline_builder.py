"""
GhostRoute — Telemetry Timeline Builder
==========================================
Constructs chronological event timelines detailing system actions and technique correlations.
"""

from __future__ import annotations

from typing import List, Optional

from telemetry.models import CanonicalTelemetry, TimelineEvent


class TimelineBuilder:
    """
    Assembles normalized telemetry records into chronological system execution timelines.
    """

    def build_timeline(self, events: List[CanonicalTelemetry]) -> List[TimelineEvent]:
        """Convert telemetry events into a sorted TimelineEvent list."""
        timeline: List[TimelineEvent] = []

        for ev in events:
            # Determine Action
            action = "process_created"
            entity_name = ev.process_name or "unknown_process"
            if ev.dest_ip:
                action = "network_connected"
                entity_name = f"{ev.dest_ip}:{ev.dest_port or 80}"

            timeline.append(TimelineEvent(
                timestamp=ev.timestamp,
                entity_name=entity_name,
                action=action,
                evidence_id=ev.id,
                detection_name=ev.mapped_canonical_detection,
                techniques=ev.mapped_techniques,
                vendor_source=ev.vendor_source,
            ))

        # Sort chronologically by timestamp
        return sorted(timeline, key=lambda x: x.timestamp)
