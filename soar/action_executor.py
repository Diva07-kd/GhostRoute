"""
GhostRoute — Action Executor
==============================
Dispatches connector tasks to registered integration interfaces or dry-run simulators.
"""

from __future__ import annotations

import datetime
from typing import Dict, Any, Optional
from soar.models import ConnectorTask, ExecutionResult, AutomationAction
from soar.connector_interface import BaseConnector


class ActionExecutor:
    """
    Executes connector tasks in simulation or real environments.
    """

    def __init__(self) -> None:
        self._connectors: Dict[str, BaseConnector] = {}

    def register_connector(self, connector_type: str, connector: BaseConnector) -> None:
        """Register a concrete adapter for a connector type."""
        self._connectors[connector_type.lower()] = connector

    def execute_task(
        self,
        action_id: str,
        task: ConnectorTask,
        simulation_mode: bool = True
    ) -> ExecutionResult:
        """Execute a single ConnectorTask."""
        c_type = task.connector_type.lower()
        
        if simulation_mode:
            # Simulated Dry-Run
            return ExecutionResult(
                action_id=action_id,
                task_id=task.task_id,
                status="success",
                output={
                    "simulated": True,
                    "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
                    "target": task.target,
                    "action": task.action
                }
            )

        # Real Execution Mode
        connector = self._connectors.get(c_type)
        if not connector:
            return ExecutionResult(
                action_id=action_id,
                task_id=task.task_id,
                status="failed",
                error_message=f"Connector adapter for type '{task.connector_type}' is not registered."
            )

        try:
            res = connector.execute_task(task.action, task.target, task.parameters)
            return ExecutionResult(
                action_id=action_id,
                task_id=task.task_id,
                status="success",
                output=res
            )
        except Exception as e:
            return ExecutionResult(
                action_id=action_id,
                task_id=task.task_id,
                status="failed",
                error_message=str(e)
            )
