"""
GhostRoute — Incident Timeline Builder
========================================
Compiles and chronologically sorts process execution and authentication events.
"""

from __future__ import annotations

from typing import List, Any
from incident_builder.models import IncidentTimelineEvent


class IncidentTimelineBuilder:
    """
    Assembles chronological timelines of observed activity.
    """

    def build_timeline(self, events: List[Any], detections: List[Any]) -> List[IncidentTimelineEvent]:
        """Aggregate, sort, and format events and detections into a chronological list."""
        raw_entries = []

        # 1. Add Canonical Telemetry events
        for ev in events:
            desc = f"Process {ev.process_name} executed on host {ev.host}"
            if ev.command_line:
                desc += f" with command line: {ev.command_line}"
            if ev.user:
                desc += f" under user context: {ev.user}"
            
            raw_entries.append({
                "timestamp": ev.timestamp,
                "event_id": ev.id,
                "description": desc,
                "nodes": [ev.id]
            })

        # 2. Add Detection Rule matches
        for det in detections:
            trigger_id = getattr(det, "event_id", "")
            det_id = getattr(det, "id", "det-" + str(trigger_id))
            det_name = getattr(det, "name", "Detection Triggered")
            
            raw_entries.append({
                "timestamp": getattr(det, "timestamp", getattr(events[0], "timestamp", "")) if events else "",
                "event_id": det_id,
                "description": f"Detection: '{det_name}' triggered (Severity: {getattr(det, 'severity', 'medium')})",
                "nodes": [det_id]
            })

        # Sort chronologically by timestamp
        raw_entries.sort(key=lambda x: x["timestamp"])

        return [
            IncidentTimelineEvent(
                timestamp=entry["timestamp"],
                event_id=entry["event_id"],
                description=entry["description"],
                associated_nodes=entry["nodes"]
            )
            for entry in raw_entries
        ]
