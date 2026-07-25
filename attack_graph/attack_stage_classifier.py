"""
GhostRoute — Attack Stage Classifier
=======================================
Categorizes entities and process commands into standard MITRE tactics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Set
from attack_graph.models import AttackNode, AttackStage, AttackPath


class AttackStageClassifier:
    """
    Classifies nodes and paths into standard Kill Chain stages based on heuristics.
    """

    def __init__(self) -> None:
        self.technique_to_stage = {
            "T1078": "Initial Access",
            "T1190": "Initial Access",
            "T1059": "Execution",
            "T1204": "Execution",
            "T1543": "Persistence",
            "T1053": "Persistence",
            "T1547": "Persistence",
            "T1548": "Privilege Escalation",
            "T1068": "Privilege Escalation",
            "T1070": "Defense Evasion",
            "T1562": "Defense Evasion",
            "T1003": "Credential Access",
            "T1016": "Discovery",
            "T1082": "Discovery",
            "T1021.001": "Lateral Movement",
            "T1021": "Lateral Movement",
            "T1090": "Lateral Movement",
            "T1114": "Collection",
            "T1048": "Exfiltration",
            "T1485": "Impact",
            "T1486": "Impact",
            "T1489": "Impact",
        }

    def classify_node(self, node: AttackNode) -> str:
        """Classify a single AttackNode into an attack stage."""
        t = node.node_type.lower()
        name = node.name.lower()
        cmd = str(node.properties.get("command_line", "")).lower()

        # 1. Check technique overlaps
        techs = node.properties.get("techniques", [])
        for tech in techs:
            stage = self.technique_to_stage.get(tech.upper())
            if stage:
                return stage
            # Match sub-technique prefix
            prefix = tech.split(".")[0].upper()
            stage = self.technique_to_stage.get(prefix)
            if stage:
                return stage

        # 2. Check Process heuristics
        if t == "process":
            if "psexec" in cmd or "wmiexec" in cmd or "mstsc" in cmd:
                return "Lateral Movement"
            if "mimikatz" in cmd or "lsass" in cmd or "sekurlsa" in cmd or "nanodump" in cmd:
                return "Credential Access"
            if "vssadmin" in cmd or "wevtutil" in cmd or "cipher" in cmd:
                return "Impact"
            if "schtasks" in cmd or "reg add" in cmd:
                return "Persistence"
            if "whoami" in cmd or "net user" in cmd or "ipconfig" in cmd:
                return "Discovery"
            if "powershell" in name or "cmd.exe" in name:
                return "Execution"

        # 3. Check Registry / Service / Task heuristics
        if t == "registry":
            if "currentversion\\run" in name or "services\\" in name:
                return "Persistence"
        if t == "service":
            return "Persistence"
        if t == "scheduled task":
            return "Persistence"

        # 4. Check IP heuristics
        if t == "ip":
            # Direct network communication
            return "Lateral Movement"

        # Fallback default
        return "Execution"

    def classify_path_stages(self, path: AttackPath, nodes_map: Dict[str, AttackNode]) -> List[AttackStage]:
        """Aggregate all stages present in an AttackPath."""
        stage_nodes: Dict[str, List[str]] = {}
        for nid in path.hops:
            node = nodes_map.get(nid)
            if node:
                stage = self.classify_node(node)
                stage_nodes.setdefault(stage, []).append(nid)

        results = []
        for stage_name, nids in stage_nodes.items():
            results.append(
                AttackStage(
                    stage_name=stage_name,
                    confidence=85.0 if len(nids) > 1 else 60.0,
                    associated_nodes=nids
                )
            )
        return results
