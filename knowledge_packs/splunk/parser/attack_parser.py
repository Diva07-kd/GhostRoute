"""
GhostRoute — Splunk Rule ATT&CK Parser
========================================
Parses MITRE ATT&CK technique IDs and tactics from Splunk YAML rules.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple


class SplunkAttackParser:
    """Parses MITRE ATT&CK classifications from rule tags."""

    def parse_attack(self, data: Dict[str, Any]) -> Tuple[List[str], List[str]]:
        tags = data.get("tags", {})
        
        # Techniques are typically listed under mitre_attack_id
        techniques = tags.get("mitre_attack_id", [])
        if isinstance(techniques, str):
            techniques = [techniques]

        # Tactics are occasionally listed under kill_chain_phases
        tactics = tags.get("kill_chain_phases", [])
        if isinstance(tactics, str):
            tactics = [tactics]

        # Clean/normalize values
        tech_list = [t.upper() for t in techniques if t]
        tac_list = [t.title() for t in tactics if t]

        return tech_list, tac_list
