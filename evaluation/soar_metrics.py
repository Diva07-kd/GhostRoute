"""
GhostRoute — SOAR Metrics
===========================
Evaluates playbook execution plans, selection times, and containment ratios.
"""

from __future__ import annotations

from typing import Dict, Any


class SOARMetricsCalculator:
    """
    Measures orchestration planning efficiency.
    """

    def calculate_metrics(
        self,
        selection_time_ms: float,
        planning_time_ms: float,
        actions_count: int
    ) -> Dict[str, Any]:
        """Compute playbook planning latency metrics."""
        return {
            "playbook_selection_time_ms": round(selection_time_ms, 2),
            "planning_time_ms": round(planning_time_ms, 2),
            "actions_count": actions_count
        }
