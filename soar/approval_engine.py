"""
GhostRoute — Approval Engine
==============================
Handles manual approval gates, role requirements, and multi-stage validations.
"""

from __future__ import annotations

import datetime
import uuid
from typing import List, Dict, Optional
from soar.models import ApprovalRequest, PlaybookExecutionPlan


class ApprovalEngine:
    """
    Evaluates incident requirements and validates approval requests.
    """

    def __init__(self) -> None:
        self._requests: Dict[str, ApprovalRequest] = {}

    def create_approval_requests(
        self,
        plan: PlaybookExecutionPlan,
        severity: str
    ) -> List[ApprovalRequest]:
        """Configure approval requirements based on severity levels."""
        requests = []
        sev = severity.lower()

        if sev == "critical":
            # Multi-stage approvals required (Manager + Admin)
            requests.append(
                ApprovalRequest(
                    approval_id=f"approve--{uuid.uuid4()}",
                    plan_id=plan.plan_id,
                    required_role="manager",
                    status="pending"
                )
            )
            requests.append(
                ApprovalRequest(
                    approval_id=f"approve--{uuid.uuid4()}",
                    plan_id=plan.plan_id,
                    required_role="administrator",
                    status="pending"
                )
            )
        elif sev == "high":
            # Single-stage approval (Analyst/Manager)
            requests.append(
                ApprovalRequest(
                    approval_id=f"approve--{uuid.uuid4()}",
                    plan_id=plan.plan_id,
                    required_role="analyst",
                    status="pending"
                )
            )

        for req in requests:
            self._requests[req.approval_id] = req

        return requests

    def approve_request(self, approval_id: str, approver: str) -> bool:
        """Approve a pending approval gate."""
        req = self._requests.get(approval_id)
        if not req or req.status != "pending":
            return False

        updated = ApprovalRequest(
            approval_id=req.approval_id,
            plan_id=req.plan_id,
            required_role=req.required_role,
            status="approved",
            approver=approver,
            timestamp=datetime.datetime.now(datetime.UTC).isoformat()
        )
        self._requests[approval_id] = updated
        return True

    def get_pending_approvals(self, plan_id: Optional[str] = None) -> List[ApprovalRequest]:
        """List all pending approval requests."""
        results = []
        for req in self._requests.values():
            if req.status == "pending":
                if plan_id is None or req.plan_id == plan_id:
                    results.append(req)
        return results
