"""
GhostRoute — SOAR Workflow Engine
===================================
Orchestrates approval checks, sequential task executions, and handles execution failures.
"""

from __future__ import annotations

import datetime
from typing import Dict, List, Tuple
from soar.models import PlaybookExecutionPlan, ExecutionResult, RollbackPlan
from soar.action_executor import ActionExecutor
from soar.approval_engine import ApprovalEngine
from soar.rollback_engine import RollbackEngine


class WorkflowEngine:
    """
    Coordinates state transitions and dispatches actions to connectors.
    """

    def __init__(
        self,
        executor: ActionExecutor,
        approval_engine: ApprovalEngine,
        rollback_engine: RollbackEngine
    ) -> None:
        self.executor = executor
        self.approval_engine = approval_engine
        self.rollback_engine = rollback_engine
        self.execution_results: Dict[str, List[ExecutionResult]] = {}
        self.rollback_results: Dict[str, List[ExecutionResult]] = {}

    def execute_plan(
        self,
        plan: PlaybookExecutionPlan,
        operator: str = "automation-engine"
    ) -> Tuple[str, List[ExecutionResult]]:
        """Validate approvals, execute actions, and rollback on failure."""
        plan_id = plan.plan_id
        
        # 1. Verification of Pending Approvals
        pending = self.approval_engine.get_pending_approvals(plan_id)
        if pending:
            return "pending_approval", []

        # 2. Transition state to in_progress
        # Recreate Plan model to update status
        in_progress_plan = PlaybookExecutionPlan(
            plan_id=plan.plan_id,
            playbook_id=plan.playbook_id,
            incident_id=plan.incident_id,
            actions=plan.actions,
            status="in_progress",
            simulation_mode=plan.simulation_mode
        )

        results: List[ExecutionResult] = []
        self.execution_results[plan_id] = results
        
        failed = False
        # 3. Sequenced execution loop
        for action in plan.actions:
            for task in action.tasks:
                res = self.executor.execute_task(action.action_id, task, plan.simulation_mode)
                results.append(res)
                if res.status == "failed":
                    failed = True
                    break
            if failed:
                break

        if failed:
            # 4. Trigger Rollback Engine LIFO sequence
            rollback_plan = self.rollback_engine.compile_rollback_plan(plan)
            roll_res = self.rollback_engine.execute_rollback(
                rollback_plan,
                self.executor,
                plan.simulation_mode
            )
            self.rollback_results[plan_id] = roll_res
            
            return "failed", results

        return "completed", results
class AuditEngine:
    """
    Logs and preserves execution histories.
    """
    pass
