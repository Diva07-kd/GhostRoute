"""
GhostRoute — Playbook Selector
================================
Matches incident properties and techniques to the most appropriate response playbook.
"""

from __future__ import annotations

from typing import List
from soar.models import Playbook
from incident_builder.models import Incident


class PlaybookSelector:
    """
    Evaluates incident properties to select a matching playbook.
    """

    def select_playbook(self, incident: Incident, playbooks: List[Playbook]) -> Playbook:
        """Select a playbook based on incident characteristics. Default to Evidence Preservation."""
        
        # 1. Check for Ransomware/Impact techniques -> Ransomware Response
        if any(t.startswith("T148") for t in incident.techniques) or incident.severity == "critical":
            for pb in playbooks:
                if pb.playbook_id == "pb-ransomware-response":
                    return pb

        # 2. Check for Credential Access techniques -> Credential Compromise
        if any(t.startswith("T1003") for t in incident.techniques):
            for pb in playbooks:
                if pb.playbook_id == "pb-credential-compromise":
                    return pb

        # 3. Check for Lateral Movement techniques -> Host Isolation
        if any(t.startswith("T1021") for t in incident.techniques):
            for pb in playbooks:
                if pb.playbook_id == "pb-host-isolation":
                    return pb

        # 4. Check for Execution or Malware Families -> Malware Infection
        if incident.malware_families or any(t.startswith("T1059") for t in incident.techniques):
            for pb in playbooks:
                if pb.playbook_id == "pb-malware-infection":
                    return pb

        # Fallback to Evidence Preservation
        for pb in playbooks:
            if pb.playbook_id == "pb-evidence-preservation":
                return pb

        return playbooks[0] if playbooks else None
