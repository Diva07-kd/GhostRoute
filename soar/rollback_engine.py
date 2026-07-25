"""
GhostRoute — Rollback Engine
==============================
Compiles and triggers LIFO rollback actions to revert successful modifications upon failure.
"""

from __future__ import annotations

from typing import List, Dict
from soar.models import RollbackPlan, PlaybookExecutionPlan, AutomationAction, ExecutionResult
from soar.action_executor import ActionExecutor


class RollbackEngine:
    """
    Builds and executes LIFO rollback plans for executed actions.
    """

    def compile_rollback_plan(self, plan: PlaybookExecutionPlan) -> RollbackPlan:
        """Create a RollbackPlan containing LIFO rollback actions."""
        rollback_actions: List[AutomationAction] = []

        # Loop in reverse order to undo in Last-In-First-Out order
        for action in reversed(plan.actions):
            if action.rollback_tasks:
                rollback_actions.append(
                    AutomationAction(
                        name=f"Revert: {action.name}",
                        tasks=action.rollback_tasks,
                        rollback_tasks=[] # No nested rollbacks
                    )
                )

        return RollbackPlan(
            plan_id=plan.plan_id,
            rollback_actions=rollback_actions,
            status="pending"
        )

    def execute_rollback(
        self,
        rollback_plan: RollbackPlan,
        executor: ActionExecutor,
        simulation_mode: bool = True
    ) -> List[ExecutionResult]:
        """Execute all tasks in the rollback plan and return results."""
        results: List[ExecutionResult] = []

        for action in rollback_plan.rollback_actions:
            for task in action.tasks:
                res = executor.execute_task(action.action_id, task, simulation_mode)
                results.append(res)

        return results
