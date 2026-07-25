"""
GhostRoute — Impact Detector
===============================
Detects backup deletions, mass modifications, ransomware, and log clearing.
"""

from __future__ import annotations

from typing import List
from attack_graph.models import AttackNode, AttackGraph


class ImpactDetector:
    """
    Identifies nodes representing operational impact (ransomware, log wiping).
    """

    def detect(self, graph: AttackGraph) -> List[str]:
        """Scan the graph for impact indicators."""
        matched_ids = []

        for node in graph.nodes:
            t = node.node_type.lower()
            cmd = str(node.properties.get("command_line", "")).lower()

            if t == "process":
                if any(x in cmd for x in ("vssadmin delete shadows", "wevtutil cl", "cipher /w", "wbadmin delete", "bcdedit /set")):
                    matched_ids.append(node.id)

            # Techniques check
            techs = node.properties.get("techniques", [])
            if any(x.upper().startswith("T1485") or x.upper().startswith("T1486") or x.upper().startswith("T1489") for x in techs):
                matched_ids.append(node.id)

        return list(set(matched_ids))
