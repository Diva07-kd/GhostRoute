"""
GhostRoute — SOAR Knowledge Pack
===================================
Orchestrates decision making, playbook planning, approvals, simulation, and rollback controls under BaseKnowledgePack.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List, Optional, Dict, Tuple
import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from soar.models import Playbook, PlaybookExecutionPlan, ApprovalRequest, AuditRecord, ExecutionResult
from soar.playbook_registry import PlaybookRegistry
from soar.decision_engine import DecisionEngine
from soar.execution_planner import ExecutionPlanner
from soar.action_executor import ActionExecutor
from soar.approval_engine import ApprovalEngine
from soar.simulation_engine import SimulationEngine
from soar.rollback_engine import RollbackEngine
from soar.workflow_engine import WorkflowEngine
from soar.audit_engine import AuditEngine
from soar.execution_logger import ExecutionLogger
from soar.statistics import SOARStatisticsCompiler
from soar.validators import SOARPlanValidator
from soar.export import SOARExporter
from incident_builder.models import Incident

log = structlog.get_logger(__name__)


class SOARKnowledgePack(BaseKnowledgePack):
    """
    Stateful SOAR Orchestration & Playbook Knowledge Pack.
    """

    def __init__(
        self,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata: Optional[PackMetadata] = None

        # Core Engines
        self.registry = PlaybookRegistry()
        self.decision_engine = DecisionEngine(self.registry)
        self.planner = ExecutionPlanner()
        self.executor = ActionExecutor()
        self.approval_engine = ApprovalEngine()
        self.simulation_engine = SimulationEngine()
        self.rollback_engine = RollbackEngine()
        self.workflow_engine = WorkflowEngine(
            executor=self.executor,
            approval_engine=self.approval_engine,
            rollback_engine=self.rollback_engine
        )
        self.audit_engine = AuditEngine()
        self.logger = ExecutionLogger()
        self.stats_compiler = SOARStatisticsCompiler()
        self.validator = SOARPlanValidator()
        self.exporter = SOARExporter()

        # Stateful maps
        self.plans_map: Dict[str, PlaybookExecutionPlan] = {}
        self.query_service = None # initialized in reset/sync

    @property
    def metadata(self) -> PackMetadata:
        if self._metadata is None:
            p_dir = self.pack_dir or Path(__file__).parent
            pack_json_path = p_dir / "pack.json"
            if pack_json_path.exists():
                with open(pack_json_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._metadata = PackMetadata(
                    name=data.get("name", "soar"),
                    title=data.get("title", "SOAR Pack"),
                    description=data.get("description", ""),
                    version=data.get("version", "1.0.0"),
                    author=data.get("author", "GhostRoute Team"),
                    license=data.get("license", "Apache-2.0"),
                    priority=data.get("priority", 160),
                )
            else:
                self._metadata = PackMetadata(
                    name="soar",
                    title="SOAR Orchestration Engine",
                    description="Orchestrates response planning, dry-runs, and approvals.",
                    version="1.0.0",
                    author="GhostRoute Core Team",
                    priority=160,
                )
        return self._metadata

    def initialize(self) -> bool:
        """Clear state and reset engines."""
        self.plans_map.clear()
        self.registry = PlaybookRegistry()
        self.decision_engine = DecisionEngine(self.registry)
        self.approval_engine = ApprovalEngine()
        self.audit_engine = AuditEngine()
        self.workflow_engine = WorkflowEngine(
            executor=self.executor,
            approval_engine=self.approval_engine,
            rollback_engine=self.rollback_engine
        )
        self._sync_query_service()
        log.info("soar_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.plans_map.clear()
        self.status = PackStatus.UNLOADED
        return True

    def _sync_query_service(self) -> None:
        from soar.query import SOARQueryService
        self.query_service = SOARQueryService(
            registry=self.registry,
            plans_map=self.plans_map,
            approval_engine=self.approval_engine,
            audit_engine=self.audit_engine,
            simulation_engine=self.simulation_engine
        )

    def trigger_incident_playbook(
        self,
        incident: Incident,
        simulation_mode: bool = True
    ) -> PlaybookExecutionPlan:
        """Select playbook, generate execution plan, and configure approval requests."""
        playbook = self.decision_engine.decide_playbook(incident)
        if not playbook:
            raise ValueError(f"No playbook found matching incident techniques: {incident.techniques}")

        # Compile Plan
        plan = self.planner.generate_execution_plan(
            playbook=playbook,
            incident=incident,
            simulation_mode=simulation_mode
        )

        # Register in active plans
        self.plans_map[plan.plan_id] = plan
        self._sync_query_service()

        # Generate approval requests if needed (unless auto_approve is set)
        if not playbook.auto_approve:
            self.approval_engine.create_approval_requests(plan, incident.severity)

        self.audit_engine.log_execution(
            plan=plan,
            action_name="Playbook Selected",
            status="pending",
            reason=f"Playbook {playbook.name} selected and plan compiled."
        )

        log.info(
            "soar_playbook_triggered_successfully",
            playbook_id=playbook.playbook_id,
            plan_id=plan.plan_id,
            simulation=simulation_mode
        )
        return plan

    def run_plan(self, plan_id: str, operator: str = "analyst") -> Tuple[str, List[ExecutionResult]]:
        """Transition plan status, execute tasks, log audit trails, and trigger rollbacks on failure."""
        plan = self.plans_map.get(plan_id)
        if not plan:
            raise KeyError(f"Plan ID '{plan_id}' not found.")

        # Run sequential execution workflow
        status, results = self.workflow_engine.execute_plan(plan, operator)

        # Recreate and update local plan model status
        updated_plan = PlaybookExecutionPlan(
            plan_id=plan.plan_id,
            playbook_id=plan.playbook_id,
            incident_id=plan.incident_id,
            actions=plan.actions,
            status=status,
            simulation_mode=plan.simulation_mode
        )
        self.plans_map[plan_id] = updated_plan
        self._sync_query_service()

        # Audit trail logging
        self.audit_engine.log_execution(
            plan=updated_plan,
            action_name="Playbook Run",
            status=status,
            operator=operator,
            rollback_status="completed" if status == "failed" else "none",
            reason=f"Execution workflow finished with status: {status}."
        )

        return status, results

    def validate_contents(self) -> List[str]:
        """Audit active execution plans for circular loops, dependency orders, and approvals."""
        errors = []
        for plan in self.plans_map.values():
            approvals = self.approval_engine._requests.values()
            errors.extend(self.validator.validate_plan(plan, list(approvals)))
        return errors

    def get_statistics(self) -> Any:
        """Aggregate SOAR playbook execution metrics."""
        return self.stats_compiler.compile_statistics(list(self.plans_map.values()))
