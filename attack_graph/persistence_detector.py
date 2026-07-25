"""
GhostRoute — Persistence Detector
====================================
Detects scheduled tasks, registry run keys, and service persistence techniques.
"""

from __future__ import annotations

from typing import List
from attack_graph.models import AttackNode, AttackGraph


class PersistenceDetector:
    """
    Identifies nodes representing system persistence hooks.
    """

    def detect(self, graph: AttackGraph) -> List[str]:
        """Scan the graph for persistence indicators."""
        matched_ids = []

        for node in graph.nodes:
            t = node.node_type.lower()
            name = node.name.lower()
            cmd = str(node.properties.get("command_line", "")).lower()

            if t == "process":
                if any(x in cmd for x in ("schtasks", "reg add", "sc create", "autorun")):
                    # Check for Run/RunOnce registry additions
                    if "currentversion\\run" in cmd or "services" in cmd or "create" in cmd:
                        matched_ids.append(node.id)

            elif t in ("registry", "service", "scheduled task"):
                matched_ids.append(node.id)

            # Techniques check
            techs = node.properties.get("techniques", [])
            if any(x.upper().startswith("T1543") or x.upper().startswith("T1053") or x.upper().startswith("T1547") for x in techs):
                matched_ids.append(node.id)

        return list(set(matched_ids))
