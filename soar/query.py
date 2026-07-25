"""
GhostRoute — SOAR Query API
==============================
Exposes lookup and analytics search APIs for active playbooks and execution runs.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Any
from soar.models import Playbook, PlaybookExecutionPlan, ApprovalRequest, AuditRecord
from soar.playbook_registry import PlaybookRegistry
from soar.approval_engine import ApprovalEngine
from soar.audit_engine import AuditEngine
from soar.simulation_engine import SimulationEngine


class SOARQueryService:
    """
    Search and search query API layer for playbooks, dry-runs, and compliance logs.
    """

    def __init__(
        self,
        registry: PlaybookRegistry,
        plans_map: Dict[str, PlaybookExecutionPlan],
        approval_engine: ApprovalEngine,
        audit_engine: AuditEngine,
        simulation_engine: SimulationEngine
    ) -> None:
        self.registry = registry
        self.plans = plans_map
        self.approval_engine = approval_engine
        self.audit_engine = audit_engine
        self.simulation_engine = simulation_engine

    def get_playbooks(self) -> List[Playbook]:
        """List all registered playbooks."""
        return self.registry.list_playbooks()

    def get_execution_plan(self, plan_id: str) -> Optional[PlaybookExecutionPlan]:
        """Lookup an execution plan by its ID."""
        return self.plans.get(plan_id)

    def get_execution_status(self, plan_id: str) -> Optional[str]:
        """Retrieve the current state of a plan execution (e.g. pending, completed)."""
        plan = self.get_execution_plan(plan_id)
        return plan.status if plan else None

    def get_pending_approvals(self, plan_id: Optional[str] = None) -> List[ApprovalRequest]:
        """List all pending approval requests."""
        return self.approval_engine.get_pending_approvals(plan_id)

    def get_audit_log(self, plan_id: Optional[str] = None) -> List[AuditRecord]:
        """List audit trails filtered optionally by plan ID."""
        return self.audit_engine.list_records(plan_id)

    def get_simulation(self, plan_id: str) -> Optional[Dict[str, Any]]:
        """Run and return the dry-run impact simulation details for a plan."""
        plan = self.get_execution_plan(plan_id)
        if not plan:
            return None
        return self.simulation_engine.simulate_execution(plan)
