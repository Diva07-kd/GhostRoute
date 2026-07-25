"""
GhostRoute — MITRE CALDERA Replay Adapter
=========================================
Normalizes MITRE Caldera agent/operation JSON logs into CanonicalEvent streams.
"""

from __future__ import annotations

import uuid
from datetime import datetime, UTC
from ghostroute.schema.canonical_event import CanonicalEvent, EventType


class CalderaAdapter:
    """
    Parses Caldera operation execution records into CanonicalEvents.
    """

    @staticmethod
    def parse_caldera_step(step: dict[str, Any]) -> CanonicalEvent:
        # Map Caldera JSON properties
        timestamp_str = step.get("decide", datetime.now(UTC).isoformat())
        ts = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))

        ability = step.get("ability", {})
        technique_id = ability.get("technique_id", "Unknown")

        # Map to CanonicalEvent structure
        return CanonicalEvent(
            event_id=str(uuid.uuid4()),
            timestamp=ts,
            source_type="mordor",
            src_entity=step.get("host", "CALDERA-AGENT"),
            dst_entity=step.get("destination", None),
            event_type=EventType.process_create,
            extra={
                "command_line": step.get("command", ""),
                "executor": ability.get("executor", ""),
            },
            technique_label=technique_id,
        )
