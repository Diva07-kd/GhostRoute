"""
GhostRoute — SOAR Plan Validator
==================================
Audits execution plans for circular workflows, dependency sequencing, and missing approvals.
"""

from __future__ import annotations

from typing import List
from soar.models import PlaybookExecutionPlan, ApprovalRequest


class SOARPlanValidator:
    """
    Validates security response plans for structural dependency loops.
    """

    def validate_plan(
        self,
        plan: PlaybookExecutionPlan,
        approvals: List[ApprovalRequest]
    ) -> List[str]:
        """Perform validation scan and return list of discrepancy strings."""
        errors: List[str] = []

        # 1. Missing Approvals validation
        if plan.status == "in_progress" or plan.status == "completed":
            pending = [a for a in approvals if a.status == "pending" and a.plan_id == plan.plan_id]
            if pending:
                errors.append(f"Plan {plan.plan_id} was executed while {len(pending)} approvals were still pending.")

        # 2. Dependency Sequencing Check
        # Rule: Evidence preservation MUST happen before host isolation (or any other destructive containment task)
        preservation_idx = -1
        isolation_idx = -1

        for idx, action in enumerate(plan.actions):
            if "Preserve" in action.name or any(t.action == "collect_memory" for t in action.tasks):
                preservation_idx = idx
            if "Isolate" in action.name or any(t.action == "isolate" for t in action.tasks):
                isolation_idx = idx

        if isolation_idx != -1 and preservation_idx != -1:
            if isolation_idx < preservation_idx:
                errors.append("Sequence error: Destructive action (Isolate) is scheduled before Evidence Preservation.")

        # 3. Circular Dependency Check
        # Check if the same target has conflicting actions (e.g. isolate and reconnect in the same plan)
        targets_isolated = set()
        targets_reconnected = set()
        for action in plan.actions:
            for task in action.tasks:
                if task.action == "isolate":
                    targets_isolated.add(task.target)
                elif task.action == "reconnect":
                    targets_reconnected.add(task.target)

        overlap = targets_isolated.intersection(targets_reconnected)
        if overlap:
            errors.append(f"Circular target action loop: Targets {overlap} are both isolated and reconnected in same plan.")

        return errors
