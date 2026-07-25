"""
GhostRoute — SOAR Execution Logger
=====================================
Utility for publishing structured execution diagnostic log statements.
"""

from __future__ import annotations

import structlog

log = structlog.get_logger(__name__)


class ExecutionLogger:
    """
    Structured trace logger for playbook steps.
    """

    def log_task_start(self, plan_id: str, action_name: str, target: str) -> None:
        log.info("soar_task_execution_started", plan_id=plan_id, action=action_name, target=target)

    def log_task_complete(self, plan_id: str, action_name: str, status: str) -> None:
        log.info("soar_task_execution_completed", plan_id=plan_id, action=action_name, status=status)

    def log_rollback_trigger(self, plan_id: str, reason: str) -> None:
        log.warn("soar_rollback_triggered", plan_id=plan_id, reason=reason)
