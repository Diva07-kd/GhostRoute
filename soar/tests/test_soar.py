"""
GhostRoute — SOAR Orchestration & Playbook Engine Unit Tests
==============================================================
Validates selection, decision logic, plan sequencing, simulations, approvals,
connector interfaces, audit logs, rollback triggers, validators, queries, and reports.
"""

from __future__ import annotations

import json
import pytest
from soar.models import Playbook, PlaybookExecutionPlan, AutomationAction, ConnectorTask
from soar.playbook_registry import PlaybookRegistry
from soar.playbook_selector import PlaybookSelector
from soar.decision_engine import DecisionEngine
from soar.execution_planner import ExecutionPlanner
from soar.action_executor import ActionExecutor
from soar.approval_engine import ApprovalEngine
from soar.simulation_engine import SimulationEngine
from soar.rollback_engine import RollbackEngine
from soar.workflow_engine import WorkflowEngine
from soar.audit_engine import AuditEngine
from soar.statistics import SOARStatisticsCompiler
from soar.validators import SOARPlanValidator
from soar.export import SOARExporter
from soar.pack import SOARKnowledgePack
from soar.connector_interface import BaseConnector

from incident_builder.models import Incident, RootCauseAnalysis, BlastRadius, AffectedAsset, EvidenceItem


class MockConnector(BaseConnector):
    """Mock integration adapter for testing."""
    def execute_task(self, action: str, target: str, parameters: dict) -> dict:
        return {"execution": "success", "action": action, "target": target}


@pytest.fixture
def sample_incident() -> Incident:
    br = BlastRadius(
        affected_hosts=["DESKTOP-1"],
        affected_users=["Administrator"],
        affected_credentials=["Administrator"],
        affected_services=[],
        affected_domains=["malicious.com"],
        affected_network_segments=["10.0.0.0/24"],
        affected_assets=[
            AffectedAsset(asset_id="host-1", asset_type="Host", name="DESKTOP-1", criticality="medium")
        ]
    )
    rc = RootCauseAnalysis(
        initial_access_vector="T1021.001 RDP",
        first_malicious_process="psexec.exe",
        first_compromised_user="Administrator",
        first_compromised_host="DESKTOP-1",
        first_detection="PsExec Remote Execution Tool",
        supporting_evidence=["evd-1"]
    )
    return Incident(
        incident_id="incident--123",
        title="Active lateral compromise across DESKTOP-1",
        severity="high",
        priority="high",
        status="new",
        start_time="2026-07-24T12:00:00Z",
        end_time="2026-07-24T12:05:00Z",
        root_cause=rc,
        blast_radius=br,
        threat_actors=[],
        campaigns=[],
        malware_families=[],
        techniques=["T1021.001"],
        evidence=[],
        timeline=[],
        attack_chains=[],
        risk_score=75.0,
        confidence=90.0
    )


def test_playbook_selection(sample_incident):
    """Verify selection of playbooks matching technique characteristics."""
    selector = PlaybookSelector()
    registry = PlaybookRegistry()
    playbooks = registry.list_playbooks()

    pb = selector.select_playbook(sample_incident, playbooks)
    # T1021 should map to Host Isolation
    assert pb.playbook_id == "pb-host-isolation"


def test_decision_and_planning(sample_incident):
    """Verify playbook decisions and execution plan compiling."""
    registry = PlaybookRegistry()
    engine = DecisionEngine(registry)
    planner = ExecutionPlanner()

    pb = engine.decide_playbook(sample_incident)
    assert pb is not None

    plan = planner.generate_execution_plan(pb, sample_incident, simulation_mode=True)
    assert plan.playbook_id == pb.playbook_id
    assert len(plan.actions) > 0
    # First task should always be evidence collection
    assert plan.actions[0].tasks[0].action == "collect_memory"


def test_dry_run_simulation(sample_incident):
    """Verify simulation mode impact and risk estimation outputs."""
    registry = PlaybookRegistry()
    planner = ExecutionPlanner()
    sim_engine = SimulationEngine()

    pb = registry.get_playbook("pb-host-isolation")
    plan = planner.generate_execution_plan(pb, sample_incident)
    
    sim_res = sim_engine.simulate_execution(plan)
    assert sim_res["simulation_mode"] is True
    assert len(sim_res["planned_actions"]) > 0
    assert len(sim_res["expected_impact"]) > 0


def test_approval_gates(sample_incident):
    """Verify severity-based approval requirements (auto-approve vs manual)."""
    pack = SOARKnowledgePack()
    pack.initialize()
    pack.load()

    plan = pack.trigger_incident_playbook(sample_incident, simulation_mode=True)
    
    # Incident severity is 'high' -> Single-stage approval required
    pending = pack.approval_engine.get_pending_approvals(plan.plan_id)
    assert len(pending) == 1
    assert pending[0].required_role == "analyst"

    # Try execution (should block since approval is pending)
    status, _ = pack.run_plan(plan.plan_id)
    assert status == "pending_approval"

    # Approve request
    assert pack.approval_engine.approve_request(pending[0].approval_id, "SecOpsLead") is True
    assert len(pack.approval_engine.get_pending_approvals(plan.plan_id)) == 0


def test_connector_and_executor(sample_incident):
    """Verify custom connector registrations and task dispatches."""
    executor = ActionExecutor()
    mock_edr = MockConnector()
    executor.register_connector("endpoint", mock_edr)

    task = ConnectorTask(connector_type="endpoint", action="isolate", target="DESKTOP-1")
    # Simulation mode
    sim_res = executor.execute_task("action-1", task, simulation_mode=True)
    assert sim_res.status == "success"
    assert sim_res.output["simulated"] is True

    # Real mode
    real_res = executor.execute_task("action-1", task, simulation_mode=False)
    assert real_res.status == "success"
    assert real_res.output["execution"] == "success"


def test_execution_failure_and_rollback(sample_incident):
    """Verify LIFO rollback trigger upon connector execution errors."""
    pack = SOARKnowledgePack()
    pack.initialize()
    pack.load()

    # Trigger critical incident to test rollback (Ransomware pb)
    crit_incident = Incident(
        incident_id="incident--123",
        title="Ransomware attack",
        severity="critical",
        priority="immediate",
        status="new",
        start_time="2026-07-24T12:00:00Z",
        end_time="2026-07-24T12:05:00Z",
        root_cause=sample_incident.root_cause,
        blast_radius=sample_incident.blast_radius,
        techniques=["T1486"],
        risk_score=95.0,
        confidence=90.0
    )

    plan = pack.trigger_incident_playbook(crit_incident, simulation_mode=False)
    
    # Approve requests (Manager + Admin required for critical)
    pending = pack.approval_engine.get_pending_approvals(plan.plan_id)
    assert len(pending) == 2
    for app in pending:
        pack.approval_engine.approve_request(app.approval_id, "SysAdmin")

    # Force connector failure by not registering active adapters in real mode
    status, results = pack.run_plan(plan.plan_id)
    assert status == "failed"
    # Verification that rollbacks were executed
    assert len(pack.workflow_engine.rollback_results[plan.plan_id]) > 0


def test_audit_logs_and_stats(sample_incident):
    """Verify audit trails and stats aggregations."""
    pack = SOARKnowledgePack()
    pack.initialize()
    
    plan = pack.trigger_incident_playbook(sample_incident)
    
    # Audit check
    records = pack.audit_engine.list_records(plan.plan_id)
    assert len(records) > 0
    assert "Playbook Selected" in records[0].action_name

    # Stats check
    stats = pack.get_statistics()
    assert "execution_statistics" in stats
    assert stats["execution_statistics"]["total_runs"] == 1


def test_validators_exporters_and_queries(sample_incident):
    """Verify structure validators, queries, and Markdown/HTML report formats."""
    pack = SOARKnowledgePack()
    pack.initialize()

    plan = pack.trigger_incident_playbook(sample_incident)

    # Queries
    assert pack.query_service.get_execution_plan(plan.plan_id) is not None
    assert pack.query_service.get_execution_status(plan.plan_id) == "pending"

    # Validators
    errors = pack.validate_contents()
    assert len(errors) == 0

    # Exporters
    report = pack.exporter.report_generator.generate_summary(
        plan=plan,
        results=[],
        approvals=[],
        failures=[],
        rollback_info={}
    )
    md = pack.exporter.export_markdown(plan, [], [], [], {})
    html = pack.exporter.export_html(plan, [], [], [], {})

    assert "PLAYBOOK EXECUTION SUMMARY" in report
    assert "Execution Plan ID:" in md
    assert "<html>" in html
