"""
GhostRoute — Microsoft Sentinel Threat Parser
===============================================
Parses MITRE ATT&CK technique IDs and tactics from Microsoft Sentinel YAML rules.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple


class SentinelThreatParser:
    """Parses MITRE ATT&CK classifications from rule configs."""

    def parse_threat(self, data: Dict[str, Any]) -> Tuple[List[str], List[str]]:
        # Techniques are usually listed under relevantTechniques
        techniques = data.get("relevantTechniques", [])
        if isinstance(techniques, str):
            techniques = [techniques]

        # Tactics are usually listed under tactics
        tactics = data.get("tactics", [])
        if isinstance(tactics, str):
            tactics = [tactics]

        tech_list = [t.upper() for t in techniques if t]
        tac_list = [t.title() for t in tactics if t]

        return tech_list, tac_list
