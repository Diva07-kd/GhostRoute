"""
GhostRoute — Windows Event Relationship Engine
================================================
Indexes and maps Event IDs to common security operation behaviors
(e.g., 4688 -> Process Creation, 4624 -> Logon Success).
"""

from __future__ import annotations

from typing import Dict, List, Optional


class RelationshipBuilder:
    """
    Bidirectional relationship builder connecting Event ID codes to security action names.
    """

    def __init__(self) -> None:
        self._event_to_action: Dict[str, str] = {
            "4624": "Logon Success",
            "4625": "Failed Logon",
            "4688": "Process Creation",
            "4768": "Kerberos TGT Request",
            "4769": "Kerberos Service Ticket Request",
            "1102": "Audit Log Cleared",
            "7045": "Service Creation",
            "1": "Process Creation (Sysmon)",
            "3": "Network Connection (Sysmon)",
            "10": "Process Access (Sysmon)",
            "4104": "PowerShell Script Block Logging",
            "1116": "Defender Malware Detection",
            "8002": "NTLM Outgoing Authentication",
            "2889": "Unsigned LDAP Query",
            "5136": "Active Directory Object Modified",
        }
        self._action_to_events: Dict[str, List[str]] = {}
        self._build_reverse_index()

    def _build_reverse_index(self) -> None:
        for event_id, action in self._event_to_action.items():
            self._action_to_events.setdefault(action.lower(), []).append(event_id)

    def get_action_for_event(self, event_id: str) -> Optional[str]:
        """Lookup action name mapped to the Event ID."""
        return self._event_to_action.get(event_id)

    def get_events_for_action(self, action_name: str) -> List[str]:
        """Lookup all Event ID codes that trigger a security action."""
        return self._action_to_events.get(action_name.lower(), [])
