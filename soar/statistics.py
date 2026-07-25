"""
GhostRoute — SOAR Statistics Engine
=====================================
Compiles success rates, simulation counts, and playbook execution metrics.
"""

from __future__ import annotations

from typing import List, Dict, Any
from soar.models import PlaybookExecutionPlan


class SOARStatisticsCompiler:
    """
    Compiles KPIs and ratios for automation playbooks.
    """

    def compile_statistics(self, plans: List[PlaybookExecutionPlan]) -> Dict[str, Any]:
        """Aggregate execution plan statistics."""
        total_runs = len(plans)
        status_counts = {"pending": 0, "approved": 0, "in_progress": 0, "completed": 0, "failed": 0, "rolled_back": 0}
        simulation_count = 0
        total_actions = 0

        for plan in plans:
            status_counts[plan.status] = status_counts.get(plan.status, 0) + 1
            if plan.simulation_mode:
                simulation_count += 1
            total_actions += len(plan.actions)

        avg_actions = total_actions / total_runs if total_runs > 0 else 0.0

        return {
            "execution_statistics": {
                "total_runs": total_runs,
                "statuses": status_counts,
                "simulation_runs": simulation_count,
                "live_runs": total_runs - simulation_count
            },
            "playbook_statistics": {
                "average_actions_per_playbook": avg_actions
            }
        }
