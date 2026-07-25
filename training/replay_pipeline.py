"""
GhostRoute — Attack Replay Orchestration Pipeline
=================================================
Manages Atomic Red Team or CALDERA execution profiles and adapts replay-based telemetry.
"""

from __future__ import annotations

from training.caldera_adapter import CalderaAdapter
from ghostroute.schema.canonical_event import CanonicalEvent


class ReplayPipeline:
    """
    Parses full Operation outputs from automated threat simulators.
    """

    @staticmethod
    def load_replay_operation(op_report: dict[str, Any]) -> list[CanonicalEvent]:
        events = []
        steps = op_report.get("steps", [])
        
        for step in steps:
            # Parse individual step via CalderaAdapter
            events.append(CalderaAdapter.parse_caldera_step(step))
            
        return events
