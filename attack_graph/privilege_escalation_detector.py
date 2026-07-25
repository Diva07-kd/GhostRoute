"""
GhostRoute — Privilege Escalation Detector
=============================================
Identifies privilege escalation activity including UAC bypasses, token theft, or SC creations.
"""

from __future__ import annotations

from typing import List
from attack_graph.models import AttackNode, AttackGraph


class PrivilegeEscalationDetector:
    """
    Identifies nodes representing system privilege escalation.
    """

    def detect(self, graph: AttackGraph) -> List[str]:
        """Scan graph for privilege escalation indicators."""
        matched_ids = []

        for node in graph.nodes:
            t = node.node_type.lower()
            cmd = str(node.properties.get("command_line", "")).lower()

            if t == "process":
                if any(x in cmd for x in ("runas", "token::impersonate", "bypassuac", "elevate", "secreatepagefileprivilege")):
                    matched_ids.append(node.id)
                elif "sc.exe" in cmd and "create" in cmd:
                    matched_ids.append(node.id)

            # Techniques check
            techs = node.properties.get("techniques", [])
            if any(x.upper().startswith("T1548") or x.upper().startswith("T1068") for x in techs):
                matched_ids.append(node.id)

        return list(set(matched_ids))
