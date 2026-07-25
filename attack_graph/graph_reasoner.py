"""
GhostRoute — Attack Graph Reasoner
=====================================
Analyzes graph topology and event attributes to inject implicit correlation edges
representing lateral movements, process lineage skips, and CTI attribution linkings.
"""

from __future__ import annotations

import datetime
from typing import Dict, List, Set
from attack_graph.models import AttackEdge, AttackGraph, AttackNode


class AttackGraphReasoner:
    """
    Applies heuristics to infer logical transitions between nodes.
    """

    def reason_relations(self, graph: AttackGraph) -> AttackGraph:
        """Analyze nodes/edges and insert inferred relationships."""
        new_edges: List[AttackEdge] = []
        nodes_map = {n.id: n for n in graph.nodes}

        # 1. Credential-Based Lateral Correlation
        # Find logon/authentication events grouped by user
        user_auths: Dict[str, List[AttackNode]] = {}
        for edge in graph.edges:
            if edge.relationship_type == "Authenticated":
                src = nodes_map.get(edge.source_ref)
                dst = nodes_map.get(edge.target_ref)
                if src and dst and src.node_type == "User" and dst.node_type == "Host":
                    user_auths.setdefault(src.id, []).append(dst)

        # If a user authenticates to Host A and then Host B, add an implicit transfer edge
        for user_id, hosts in user_auths.items():
            if len(hosts) > 1:
                # Add cross-host credential dependency links
                for i in range(len(hosts) - 1):
                    h_src = hosts[i]
                    h_dst = hosts[i+1]
                    if h_src.id != h_dst.id:
                        new_edges.append(
                            AttackEdge(
                                source_ref=h_src.id,
                                target_ref=h_dst.id,
                                relationship_type="Correlated",
                                properties={
                                    "reason": "Credential reuse / lateral flow",
                                    "user_ref": user_id
                                }
                            )
                        )

        # 2. Process Lineage & Task Injection
        # If a process created a scheduled task or service, and another process is executed on the same host,
        # link them if there is timing alignment.
        tasks = [n for n in graph.nodes if n.node_type == "Scheduled Task"]
        processes = [n for n in graph.nodes if n.node_type == "Process"]
        
        for task in tasks:
            # Find creator process
            creator_proc_id = None
            for edge in graph.edges:
                if edge.target_ref == task.id and edge.relationship_type == "Created":
                    creator_proc_id = edge.source_ref
                    break
            
            if creator_proc_id:
                # Check if there is a spawned process with task name
                for proc in processes:
                    if task.name.lower() in proc.name.lower() or (
                        proc.properties.get("command_line") and task.name.lower() in proc.properties["command_line"].lower()
                    ):
                        new_edges.append(
                            AttackEdge(
                                source_ref=creator_proc_id,
                                target_ref=proc.id,
                                relationship_type="Injected",
                                properties={"reason": "Execution via Scheduled Task"}
                            )
                        )

        # 3. CTI Technique-to-Detection Correlation
        # If a Detection node lists MITRE technique IDs, link it to the STIX threat actor or malware families
        # in the graph that also utilize those same techniques.
        detections = [n for n in graph.nodes if n.node_type == "Detection"]
        cti_nodes = [n for n in graph.nodes if n.node_type in ("Threat Actor", "Malware", "Campaign")]

        for det in detections:
            det_techs = set(det.properties.get("techniques", []))
            if det_techs:
                for cti in cti_nodes:
                    cti_techs = set(cti.properties.get("techniques", []))
                    if det_techs.intersection(cti_techs):
                        new_edges.append(
                            AttackEdge(
                                source_ref=det.id,
                                target_ref=cti.id,
                                relationship_type="Attributed",
                                properties={"reason": f"Shared techniques: {list(det_techs.intersection(cti_techs))}"}
                            )
                        )

        # Return updated graph containing both observed and reasoned edges
        return AttackGraph(
            nodes=graph.nodes,
            edges=graph.edges + new_edges
        )
