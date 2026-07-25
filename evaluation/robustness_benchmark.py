"""
GhostRoute — Robustness Evaluation Benchmark
=============================================
Evaluates the stability and recall of detection/ranking under degraded conditions
(clock drift, out-of-order logs, duplicates, or missing telemetry).
"""

from __future__ import annotations

import random
from datetime import timedelta
from ghostroute.schema.canonical_event import CanonicalEvent


class RobustnessBenchmark:
    """
    Simulates degraded environment logs to assert stability of the reconstruction pipeline.
    """

    @staticmethod
    def introduce_out_of_order(events: list[CanonicalEvent], fraction: float = 0.05) -> list[CanonicalEvent]:
        """
        Shuffles a fraction of events to simulate out-of-order telemetry.
        """
        result = list(events)
        n = len(result)
        num_shuffle = int(n * fraction)
        
        for _ in range(num_shuffle):
            i = random.randint(0, n - 1)
            j = random.randint(0, n - 1)
            result[i], result[j] = result[j], result[i]
            
        return result

    @staticmethod
    def introduce_duplicates(events: list[CanonicalEvent], fraction: float = 0.05) -> list[CanonicalEvent]:
        """
        Duplicates a fraction of logs.
        """
        result = []
        for e in events:
            result.append(e)
            if random.random() < fraction:
                # Append duplicate event
                result.append(e)
        return result

    @staticmethod
    def introduce_clock_drift(events: list[CanonicalEvent], max_drift_seconds: int = 30) -> list[CanonicalEvent]:
        """
        Adds random time drifts to events.
        """
        result = []
        for e in events:
            drift = random.randint(-max_drift_seconds, max_drift_seconds)
            new_time = e.timestamp + timedelta(seconds=drift)
            # Create a clone
            cloned = CanonicalEvent(
                event_id=e.event_id,
                timestamp=new_time,
                source_type=e.source_type,
                src_entity=e.src_entity,
                dst_entity=e.dst_entity,
                event_type=e.event_type,
                extra=dict(e.extra) if e.extra else {},
            )
            result.append(cloned)
        return result
