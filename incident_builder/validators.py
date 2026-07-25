"""
GhostRoute — Incident Case Validator
=======================================
Validates incident properties, missing evidence links, and timeline order inconsistencies.
"""

from __future__ import annotations

from typing import List
from incident_builder.models import Incident


class IncidentValidator:
    """
    Validates structural completeness and timeline consistency on incident cases.
    """

    def validate_incident(self, incident: Incident) -> List[str]:
        """Perform validation scan and return list of discrepancy logs."""
        errors: List[str] = []

        # 1. Missing Evidence Check
        if not incident.evidence:
            errors.append(f"Incident {incident.incident_id} contains zero evidence nodes.")

        # 2. Timeline Chronological Order Check
        for i in range(len(incident.timeline) - 1):
            t1 = incident.timeline[i].timestamp
            t2 = incident.timeline[i+1].timestamp
            if t1 > t2:
                errors.append(
                    f"Timeline chronological violation: Event {incident.timeline[i].event_id} ({t1}) "
                    f"occurs after {incident.timeline[i+1].event_id} ({t2})."
                )

        # 3. Severity Inconsistencies Check
        if incident.risk_score >= 80.0 and incident.severity not in ("critical", "high"):
            errors.append(
                f"Severity mismatch: Risk score is high ({incident.risk_score:.1f}), "
                f"but severity is marked low/medium: {incident.severity}."
            )

        # 4. Root Cause Completeness
        rc = incident.root_cause
        if rc.first_compromised_host == "unknown":
            errors.append("Root Cause Analysis lacks first compromised host identifier.")
        if rc.first_compromised_user == "unknown":
            errors.append("Root Cause Analysis lacks first compromised user identifier.")
        if rc.first_malicious_process == "unknown":
            errors.append("Root Cause Analysis lacks first malicious process identifier.")

        # 5. Broken Evidence Reference Keys Check
        evidence_ids = {e.evidence_id for e in incident.evidence}
        for ref_id in rc.supporting_evidence:
            if ref_id not in evidence_ids:
                errors.append(f"Root cause references missing supporting evidence ID: '{ref_id}'")

        return errors
