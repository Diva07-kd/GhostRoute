"""
GhostRoute — Credential Access Detector
=========================================
Detects credential dumping, memory reads (LSASS), and hash harvesting.
"""

from __future__ import annotations

from typing import List
from attack_graph.models import AttackNode, AttackGraph


class CredentialAccessDetector:
    """
    Identifies nodes representing credential harvesting and dumping.
    """

    def detect(self, graph: AttackGraph) -> List[str]:
        """Scan the graph for credential access indicators."""
        matched_ids = []

        for node in graph.nodes:
            t = node.node_type.lower()
            name = node.name.lower()
            cmd = str(node.properties.get("command_line", "")).lower()

            if t == "process":
                if any(x in cmd for x in ("mimikatz", "sekurlsa", "lsass", "procdump", "nanodump", "comsvcs", "samru", "logonpasswords")):
                    matched_ids.append(node.id)
                elif any(x in name for x in ("mimikatz.exe", "procdump.exe", "nanodump.exe")):
                    matched_ids.append(node.id)

            elif t == "registry":
                if any(x in name for x in ("sam", "lsa", "security")):
                    matched_ids.append(node.id)

            # Techniques check
            techs = node.properties.get("techniques", [])
            if any(x.upper().startswith("T1003") for x in techs):
                matched_ids.append(node.id)

        return list(set(matched_ids))
