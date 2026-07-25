"""
GhostRoute — SOAR Audit Engine
=================================
Manages and preserves immutable records of playbook executions and approvals.
"""

from __future__ import annotations

import datetime
from typing import List, Dict
from soar.models import AuditRecord, PlaybookExecutionPlan


class AuditEngine:
    """
    Maintains incident response compliance logs.
    """

    def __init__(self) -> None:
        self._records: List[AuditRecord] = []

    def log_execution(
        self,
        plan: PlaybookExecutionPlan,
        action_name: str,
        status: str,
        operator: str = "system",
        rollback_status: str = "none",
        reason: str = "Standard IR Playbook Execution"
    ) -> AuditRecord:
        """Create and store an audit log entry."""
        record = AuditRecord(
            timestamp=datetime.datetime.now(datetime.UTC).isoformat(),
            operator=operator,
            plan_id=plan.plan_id,
            action_name=action_name,
            status=status,
            rollback_status=rollback_status,
            reason=reason
        )
        self._records.append(record)
        return record

    def list_records(self, plan_id: Optional[str] = None) -> List[AuditRecord]:
        """List all audit logs, optionally filtered by plan_id."""
        if plan_id:
            return [r for r in self._records if r.plan_id == plan_id]
        return self._records
