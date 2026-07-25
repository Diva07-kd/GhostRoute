"""
GhostRoute — Lateral Movement Detector
=========================================
Detects lateral propagation flows like remote execution tools or cross-host network connections.
"""

from __future__ import annotations

from typing import List
from attack_graph.models import AttackNode, AttackGraph


class LateralMovementDetector:
    """
    Identifies nodes representing RDP, WMI, PsExec, WinRM, and cross-host IP connections.
    """

    def detect(self, graph: AttackGraph) -> List[str]:
        """Scan the graph for lateral movement indicators and return node IDs."""
        matched_ids = []

        for node in graph.nodes:
            t = node.node_type.lower()
            name = node.name.lower()
            cmd = str(node.properties.get("command_line", "")).lower()

            # Process command line checks
            if t == "process":
                if any(x in cmd for x in ("psexec", "wmiexec", "mstsc", "winrm", "powershell -computername")):
                    matched_ids.append(node.id)
                elif any(x in name for x in ("psexec.exe", "mstsc.exe", "winrshost.exe")):
                    matched_ids.append(node.id)

            # IP destination check
            elif t == "ip":
                # Look for suspicious destination IPs linked to connections
                ip_val = node.properties.get("ip", "")
                if ip_val and ip_val not in ("127.0.0.1", "0.0.0.0", "8.8.8.8"):
                    # Check if any associated process connected to it
                    matched_ids.append(node.id)

            # Techniques check
            techs = node.properties.get("techniques", [])
            if any(x.upper().startswith("T1021") for x in techs):
                matched_ids.append(node.id)

        return list(set(matched_ids))
