"""
GhostRoute — Timeline Builder
=============================
Assembles sorted chronological timelines of correlated events.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class TimelineBuilder:
    """
    Constructs chronological event sequences within sessions.
    """

    @staticmethod
    def build_timeline(events: list[CanonicalEvent]) -> list[dict[str, str]]:
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        timeline = []
        for e in sorted_events:
            timeline.append({
                "event_id": e.event_id,
                "timestamp": e.timestamp.isoformat(),
                "event_type": e.event_type.value,
                "src_entity": e.src_entity,
                "dst_entity": e.dst_entity or "None",
            })
        return timeline
