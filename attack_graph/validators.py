"""
GhostRoute — Attack Graph Validator
======================================
Performs structural validation audits for orphan nodes, cycles, timeline violations, and broken links.
"""

from __future__ import annotations

import networkx as nx
from typing import List, Dict
from attack_graph.models import AttackGraph, AttackPath, AttackNode, AttackEdge


class AttackGraphValidator:
    """
    Validates structural consistency and path logical integrity.
    """

    def validate_graph(
        self,
        graph: AttackGraph,
        paths: List[AttackPath],
        nx_graph: nx.MultiDiGraph
    ) -> List[str]:
        """Perform validation scan and return list of error/warning strings."""
        errors: List[str] = []

        nodes_map = {node.id: node for node in graph.nodes}
        edges_map = {edge.id: edge for edge in graph.edges}

        # 1. Duplicate Edges Check
        seen_edges = set()
        for edge in graph.edges:
            key = (edge.source_ref, edge.target_ref, edge.relationship_type)
            if key in seen_edges:
                errors.append(f"Duplicate edge detected: Source={edge.source_ref}, Target={edge.target_ref}, Type={edge.relationship_type}")
            seen_edges.add(key)

        # 2. Cycle Detection in NetworkX graph (ignoring self-loops and simple bidirectional auths)
        try:
            # We check for directed cycles
            cycles = list(nx.simple_cycles(nx_graph))
            # Filter out simple 2-node cycles which might represent valid bidirectionals (like correlation)
            complex_cycles = [c for c in cycles if len(c) > 2]
            if complex_cycles:
                errors.append(f"Directed cycles detected in graph: {complex_cycles}")
        except Exception:
            pass

        # 3. Orphan Nodes Check
        if graph.nodes:
            # Nodes with degree = 0
            for node_id in nodes_map:
                if nx_graph.has_node(node_id):
                    deg = nx_graph.degree(node_id)
                    if deg == 0:
                        errors.append(f"Orphan node detected: ID={node_id}, Type={nodes_map[node_id].node_type}")

        # 4. Broken Paths & Timeline Violations
        for idx, path in enumerate(paths):
            # Check if all hops exist
            for hop in path.hops:
                if hop not in nodes_map:
                    errors.append(f"Path [{idx}] references non-existent node: '{hop}'")

            # Check if consecutive hops are linked by edges
            for i in range(len(path.hops) - 1):
                u = path.hops[i]
                v = path.hops[i+1]
                if nx_graph.has_node(u) and nx_graph.has_node(v):
                    if not nx_graph.has_edge(u, v):
                        errors.append(f"Path [{idx}] has broken transition: No edge found from '{u}' to '{v}'")

            # Check timeline chronological ordering
            timestamps = []
            for eid in path.edges:
                edge = edges_map.get(eid)
                if edge and "timestamp" in edge.properties:
                    timestamps.append(edge.properties["timestamp"])

            if len(timestamps) > 1:
                for i in range(len(timestamps) - 1):
                    if timestamps[i] > timestamps[i+1]:
                        errors.append(f"Path [{idx}] violates timeline ordering: {timestamps[i]} occurs after {timestamps[i+1]}")

        return errors
