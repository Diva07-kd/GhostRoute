"""
GhostRoute — SOAR Execution Planner
======================================
Compiles ordered, dependency-validated execution plans with rollback provisions.
"""

from __future__ import annotations

import uuid
from typing import List
from soar.models import Playbook, PlaybookExecutionPlan, AutomationAction, ConnectorTask
from incident_builder.models import Incident


class ExecutionPlanner:
    """
    Compiles chronological response actions based on playbooks and incident scopes.
    """

    def generate_execution_plan(
        self,
        playbook: Playbook,
        incident: Incident,
        simulation_mode: bool = True
    ) -> PlaybookExecutionPlan:
        """Create an ordered list of tasks and rollbacks based on the playbook and blast radius."""
        actions: List[AutomationAction] = []
        br = incident.blast_radius

        # 1. Step: Evidence Preservation (Always First)
        evidence_tasks = []
        for host in br.affected_hosts:
            evidence_tasks.append(
                ConnectorTask(
                    connector_type="endpoint",
                    action="collect_memory",
                    target=host,
                    parameters={"description": f"Collect forensic memory image from {host}"}
                )
            )
        if evidence_tasks:
            actions.append(
                AutomationAction(
                    name="Preserve Forensics Evidence",
                    tasks=evidence_tasks,
                    rollback_tasks=[] # Irreversible
                )
            )

        # 2. Step: Host Isolation
        if playbook.playbook_id in ("pb-host-isolation", "pb-ransomware-response"):
            isolate_tasks = []
            rollback_tasks = []
            for host in br.affected_hosts:
                isolate_tasks.append(
                    ConnectorTask(
                        connector_type="endpoint",
                        action="isolate",
                        target=host,
                        parameters={"reason": "Compromised host containment"}
                    )
                )
                rollback_tasks.append(
                    ConnectorTask(
                        connector_type="endpoint",
                        action="reconnect",
                        target=host,
                        parameters={"reason": "Revert host containment"}
                    )
                )
            if isolate_tasks:
                actions.append(
                    AutomationAction(
                        name="Isolate Compromised Hosts",
                        tasks=isolate_tasks,
                        rollback_tasks=rollback_tasks
                    )
                )

        # 3. Step: User Containment
        if playbook.playbook_id in ("pb-credential-compromise", "pb-ransomware-response"):
            disable_tasks = []
            rollback_tasks = []
            for user in br.affected_users:
                disable_tasks.append(
                    ConnectorTask(
                        connector_type="identity",
                        action="disable",
                        target=user,
                        parameters={"reason": "Compromised account disablement"}
                    )
                )
                rollback_tasks.append(
                    ConnectorTask(
                        connector_type="identity",
                        action="enable",
                        target=user,
                        parameters={"reason": "Re-enable user account"}
                    )
                )
            if disable_tasks:
                actions.append(
                    AutomationAction(
                        name="Disable Compromised Accounts",
                        tasks=disable_tasks,
                        rollback_tasks=rollback_tasks
                    )
                )

        # 4. Step: Network Blockings
        if br.affected_domains or br.affected_network_segments:
            block_tasks = []
            rollback_tasks = []
            for domain in br.affected_domains:
                block_tasks.append(
                    ConnectorTask(
                        connector_type="firewall",
                        action="block",
                        target=domain,
                        parameters={"type": "domain"}
                    )
                )
                rollback_tasks.append(
                    ConnectorTask(
                        connector_type="firewall",
                        action="unblock",
                        target=domain,
                        parameters={"type": "domain"}
                    )
                )
            for seg in br.affected_network_segments:
                block_tasks.append(
                    ConnectorTask(
                        connector_type="firewall",
                        action="block",
                        target=seg,
                        parameters={"type": "ip_subnet"}
                    )
                )
                rollback_tasks.append(
                    ConnectorTask(
                        connector_type="firewall",
                        action="unblock",
                        target=seg,
                        parameters={"type": "ip_subnet"}
                    )
                )
            if block_tasks:
                actions.append(
                    AutomationAction(
                        name="Block Network Indicators",
                        tasks=block_tasks,
                        rollback_tasks=rollback_tasks
                    )
                )

        # 5. Step: Create Ticket Tracker (Ticketing connector task)
        actions.append(
            AutomationAction(
                name="Begin Recovery & Incident Ticketing",
                tasks=[
                    ConnectorTask(
                        connector_type="ticketing",
                        action="create",
                        target="SecOps JIRA Board",
                        parameters={
                            "title": incident.title,
                            "severity": incident.severity
                        }
                    )
                ],
                rollback_tasks=[]
            )
        )

        return PlaybookExecutionPlan(
            plan_id=f"plan--{uuid.uuid4()}",
            playbook_id=playbook.playbook_id,
            incident_id=incident.incident_id,
            actions=actions,
            status="pending",
            simulation_mode=simulation_mode
        )
