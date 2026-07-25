"""
GhostRoute — Incident Metrics
================================
Measures incident construction rates, creation latencies, and timeline chronological consistency.
"""

from __future__ import annotations

from typing import Dict, Any


class IncidentMetricsCalculator:
    """
    Measures incident creation qualities.
    """

    def calculate_metrics(
        self,
        incident_count: int,
        generation_time_ms: float,
        timeline_violations: int
    ) -> Dict[str, Any]:
        """Compute incident timelines and quality indicators."""
        # Consistency score: 1.0 (no chronological violations) down to 0.0
        consistency = max(0.0, 1.0 - (timeline_violations / 10.0))

        return {
            "incident_count": incident_count,
            "generation_time_ms": round(generation_time_ms, 2),
            "consistency_score": round(consistency, 4)
        }
