"""
GhostRoute — Case Management Engine
======================================
Active in-memory storage manager for IncidentCases, analyst assignments, and history updates.
"""

from __future__ import annotations

import datetime
from typing import Dict, List, Optional
from incident_builder.models import Incident, IncidentCase


class IncidentCaseEngine:
    """
    Manages operational security cases and updates incident states.
    """

    def __init__(self) -> None:
        self.cases: Dict[str, IncidentCase] = {}

    def create_case(self, incident: Incident) -> IncidentCase:
        """Create a new case wrapping the incident and log history."""
        case_id = f"case--{incident.incident_id.split('--')[-1]}"
        timestamp = datetime.datetime.now(datetime.UTC).isoformat()
        
        case = IncidentCase(
            case_id=case_id,
            incident=incident,
            assigned_analyst=None,
            notes=[],
            history=[f"[{timestamp}] Case created automatically from incident {incident.incident_id}."]
        )
        self.cases[case_id] = case
        return case

    def get_case(self, case_id: str) -> Optional[IncidentCase]:
        """Lookup an active incident case by ID."""
        return self.cases.get(case_id)

    def assign_analyst(self, case_id: str, analyst: str) -> bool:
        """Assign an investigator analyst to the case."""
        case = self.cases.get(case_id)
        if not case:
            return False

        timestamp = datetime.datetime.now(datetime.UTC).isoformat()
        new_history = list(case.history) + [f"[{timestamp}] Analyst assigned: {analyst}."]
        
        # Pydantic is frozen, so we recreate the model
        self.cases[case_id] = IncidentCase(
            case_id=case.case_id,
            incident=case.incident,
            assigned_analyst=analyst,
            notes=case.notes,
            history=new_history
        )
        return True

    def transition_status(self, case_id: str, status: str) -> bool:
        """Update case status (new, in_progress, resolved, closed)."""
        case = self.cases.get(case_id)
        if not case:
            return False

        timestamp = datetime.datetime.now(datetime.UTC).isoformat()
        new_history = list(case.history) + [f"[{timestamp}] Case status updated from {case.incident.status} to {status}."]

        # Recreate Incident with new status
        inc = case.incident
        updated_incident = Incident(
            incident_id=inc.incident_id,
            title=inc.title,
            severity=inc.severity,
            priority=inc.priority,
            status=status,
            start_time=inc.start_time,
            end_time=inc.end_time,
            root_cause=inc.root_cause,
            blast_radius=inc.blast_radius,
            threat_actors=inc.threat_actors,
            campaigns=inc.campaigns,
            malware_families=inc.malware_families,
            techniques=inc.techniques,
            evidence=inc.evidence,
            timeline=inc.timeline,
            attack_chains=inc.attack_chains,
            risk_score=inc.risk_score,
            confidence=inc.confidence,
            containment_recommendations=inc.containment_recommendations,
            remediation_recommendations=inc.remediation_recommendations
        )

        self.cases[case_id] = IncidentCase(
            case_id=case.case_id,
            incident=updated_incident,
            assigned_analyst=case.assigned_analyst,
            notes=case.notes,
            history=new_history
        )
        return True

    def add_note(self, case_id: str, note: str) -> bool:
        """Add an analyst note to the case logs."""
        case = self.cases.get(case_id)
        if not case:
            return False

        timestamp = datetime.datetime.now(datetime.UTC).isoformat()
        new_notes = list(case.notes) + [note]
        new_history = list(case.history) + [f"[{timestamp}] Analyst added note."]

        self.cases[case_id] = IncidentCase(
            case_id=case.case_id,
            incident=case.incident,
            assigned_analyst=case.assigned_analyst,
            notes=new_notes,
            history=new_history
        )
        return True

    def list_cases(self) -> List[IncidentCase]:
        """List all active cases."""
        return list(self.cases.values())
