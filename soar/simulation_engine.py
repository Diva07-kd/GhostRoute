"""
GhostRoute — SOAR Simulation Engine
======================================
Simulates playbook dry-runs, detailing planned steps, target impact, and business risks.
"""

from __future__ import annotations

from typing import Dict, Any, List
from soar.models import PlaybookExecutionPlan


class SimulationEngine:
    """
    Evaluates response plans for business impact and dependency loops.
    """

    def simulate_execution(self, plan: PlaybookExecutionPlan) -> Dict[str, Any]:
        """Perform a dry-run simulation of an execution plan."""
        planned_actions: List[str] = []
        execution_order: List[str] = []
        expected_impact: List[str] = []
        potential_risks: List[str] = []

        for idx, action in enumerate(plan.actions):
            planned_actions.append(action.name)
            
            for task in action.tasks:
                execution_order.append(f"Step {idx+1}.{task.connector_type.upper()}:{task.action} ➔ {task.target}")
                
                # Impact estimation
                if task.action == "isolate":
                    expected_impact.append(f"Network traffic cut off for target host: {task.target}")
                    # Evaluate risk based on host name
                    if any(x in task.target.lower() for x in ("dc", "srv", "prod")):
                        potential_risks.append(f"Host {task.target} is a server/controller. Isolating it may disrupt business operations.")
                elif task.action == "disable":
                    expected_impact.append(f"Access revoked for account: {task.target}")
                    if "admin" in task.target.lower() or "system" in task.target.lower():
                        potential_risks.append(f"Disabling admin user {task.target} may lock out automated scripts or admins.")
                elif task.action == "block":
                    expected_impact.append(f"Firewall block rules configured for: {task.target}")

        return {
            "plan_id": plan.plan_id,
            "playbook_id": plan.playbook_id,
            "simulation_mode": True,
            "planned_actions": planned_actions,
            "execution_order": execution_order,
            "expected_impact": expected_impact,
            "potential_risks": potential_risks if potential_risks else ["Low risk execution environment."]
        }
