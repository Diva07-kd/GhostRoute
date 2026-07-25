"""
GhostRoute — Playbook Registry
=================================
Stores and manages the catalog of response playbooks.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from soar.models import Playbook


class PlaybookRegistry:
    """
    Catalog of standard automation playbooks.
    """

    def __init__(self) -> None:
        self._playbooks: Dict[str, Playbook] = {}
        self._load_standard_playbooks()

    def register_playbook(self, playbook: Playbook) -> None:
        """Add a custom playbook to the registry."""
        self._playbooks[playbook.playbook_id] = playbook

    def get_playbook(self, playbook_id: str) -> Optional[Playbook]:
        """Lookup a playbook by its ID."""
        return self._playbooks.get(playbook_id)

    def list_playbooks(self) -> List[Playbook]:
        """List all registered playbooks."""
        return list(self._playbooks.values())

    def _load_standard_playbooks(self) -> None:
        """Pre-seed standard Incident Response playbooks."""
        standards = [
            Playbook(
                playbook_id="pb-host-isolation",
                name="Host Isolation",
                description="Isolate compromised endpoints from network gateways.",
                tactics=["lateral movement", "execution"],
                severity_threshold="high",
                auto_approve=False
            ),
            Playbook(
                playbook_id="pb-credential-compromise",
                name="Credential Compromise",
                description="Revoke sessions and force password rotations on active users.",
                tactics=["credential access"],
                severity_threshold="medium",
                auto_approve=True
            ),
            Playbook(
                playbook_id="pb-malware-infection",
                name="Malware Infection",
                description="Remove malicious file payloads and clean registry run keys.",
                tactics=["execution", "persistence"],
                severity_threshold="medium",
                auto_approve=True
            ),
            Playbook(
                playbook_id="pb-ransomware-response",
                name="Ransomware Response",
                description="Immediate host isolation and shadow copy backup verification.",
                tactics=["impact"],
                severity_threshold="critical",
                auto_approve=False
            ),
            Playbook(
                playbook_id="pb-evidence-preservation",
                name="Evidence Preservation",
                description="Trigger memory dump collection and lock audit event logs.",
                tactics=["initial access", "discovery"],
                severity_threshold="low",
                auto_approve=True
            )
        ]
        
        for pb in standards:
            self.register_playbook(pb)
