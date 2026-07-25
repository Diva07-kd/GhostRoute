"""
GhostRoute — SOAR Pydantic Models
===================================
Immutable Pydantic models representing Playbooks, tasks, execution plans,
approval requests, rollbacks, and audits.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class BaseModelConfig(BaseModel):
    """Enforces immutability for all configurations."""

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class Playbook(BaseModelConfig):
    """Represents a predefined orchestration playbook structure."""

    playbook_id: str = Field(..., description="Unique playbook identifier")
    name: str = Field(..., description="Playbook category name (e.g. Host Isolation)")
    description: str = Field(..., description="Operational summary explanation")
    tactics: List[str] = Field(default_factory=list, description="Targeted MITRE tactics")
    severity_threshold: str = Field(default="medium", description="Minimum severity tier required")
    auto_approve: bool = Field(default=False, description="Whether this playbook executes without manual approvals")


class ConnectorTask(BaseModelConfig):
    """Individually dispatched workflow task targeted at a connector abstraction."""

    task_id: str = Field(default_factory=lambda: f"task--{uuid.uuid4()}")
    connector_type: str = Field(..., description="Target category (endpoint, firewall, identity, email, ticketing, notification)")
    action: str = Field(..., description="Task operation (isolate, disable, reset, block, send, create)")
    target: str = Field(..., description="Target identifier or configuration")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Metadata execution properties")


class AutomationAction(BaseModelConfig):
    """A logical step in a playbook combining connector tasks and corresponding rollbacks."""

    action_id: str = Field(default_factory=lambda: f"action--{uuid.uuid4()}")
    name: str = Field(..., description="Action step name (e.g. Isolate Target Host)")
    tasks: List[ConnectorTask] = Field(default_factory=list)
    rollback_tasks: List[ConnectorTask] = Field(default_factory=list)


class PlaybookExecutionPlan(BaseModelConfig):
    """Ordered response plan ready for simulation or real execution."""

    plan_id: str = Field(default_factory=lambda: f"plan--{uuid.uuid4()}")
    playbook_id: str = Field(..., description="Selected playbook ID")
    incident_id: str = Field(..., description="Triggering incident ID")
    actions: List[AutomationAction] = Field(default_factory=list, description="Sequenced actions list")
    status: str = Field(default="pending", description="Plan state (pending, approved, in_progress, completed, failed, rolled_back)")
    simulation_mode: bool = Field(default=True, description="Whether execution runs as dry-run simulation")


class ExecutionResult(BaseModelConfig):
    """Structured results from running a single task."""

    action_id: str = Field(..., description="Source action ID")
    task_id: str = Field(..., description="Source task ID")
    status: str = Field(..., description="Task result (success, failed, skipped)")
    output: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = Field(default=None)


class ApprovalRequest(BaseModelConfig):
    """Human-in-the-loop approval gates definition."""

    approval_id: str = Field(default_factory=lambda: f"approve--{uuid.uuid4()}")
    plan_id: str = Field(..., description="Plan requiring validation")
    required_role: str = Field(..., description="Authorized role (analyst, manager, administrator)")
    status: str = Field(default="pending", description="Approval state (pending, approved, rejected)")
    approver: Optional[str] = Field(default=None)
    timestamp: Optional[str] = Field(default=None)


class RollbackPlan(BaseModelConfig):
    """Aggregated actions designed to revert reversible commands."""

    plan_id: str = Field(..., description="Original execution plan ID")
    rollback_actions: List[AutomationAction] = Field(default_factory=list)
    status: str = Field(default="pending", description="Rollback state")


class AuditRecord(BaseModelConfig):
    """Immutable audit records for compliance reporting."""

    record_id: str = Field(default_factory=lambda: f"audit--{uuid.uuid4()}")
    timestamp: str = Field(..., description="ISO timestamp of log")
    operator: str = Field(..., description="User or automation engine who triggered action")
    plan_id: str = Field(..., description="Plan context reference")
    action_name: str = Field(..., description="Name of executed action")
    status: str = Field(..., description="Result state")
    rollback_status: str = Field(default="none", description="Reversion status")
    reason: str = Field(..., description="Logic explanation or notes")


class SOARReport(BaseModelConfig):
    """Comprehensive run history report."""

    report_id: str = Field(default_factory=lambda: f"report--{uuid.uuid4()}")
    plan_id: str = Field(...)
    actions_performed: List[Dict[str, Any]] = Field(default_factory=list)
    approvals: List[Dict[str, Any]] = Field(default_factory=list)
    failures: List[str] = Field(default_factory=list)
    rollback_info: Dict[str, Any] = Field(default_factory=dict)
