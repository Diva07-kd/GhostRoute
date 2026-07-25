"""
GhostRoute — Attack Graph Statistics Compiler
================================================
Aggregates node distributions, edge counts, stage coverages, and technique frequencies.
"""

from __future__ import annotations

from typing import Dict, List, Any
from attack_graph.models import AttackGraph, AttackChain, AttackPath, AttackNode, AttackEdge


class AttackGraphStatisticsCompiler:
    """
    Compiles diagnostic summaries and counts over attack graph topologies.
    """

    def __init__(
        self,
        graph: AttackGraph,
        paths: List[AttackPath],
        chains: List[AttackChain],
    ) -> None:
        self.graph = graph
        self.paths = paths
        self.chains = chains

    def compile_statistics(self) -> Dict[str, Any]:
        """Aggregate all metrics into a nested dictionary structure."""
        
        # 1. Node Statistics
        node_counts: Dict[str, int] = {}
        for node in self.graph.nodes:
            node_counts[node.node_type] = node_counts.get(node.node_type, 0) + 1

        # 2. Edge Statistics
        edge_counts: Dict[str, int] = {}
        for edge in self.graph.edges:
            edge_counts[edge.relationship_type] = edge_counts.get(edge.relationship_type, 0) + 1

        # 3. Stage Statistics
        stage_counts: Dict[str, int] = {}
        for chain in self.chains:
            for stage in chain.stages:
                stage_counts[stage.stage_name] = stage_counts.get(stage.stage_name, 0) + 1

        # 4. ATT&CK Statistics
        tech_counts: Dict[str, int] = {}
        for node in self.graph.nodes:
            techs = node.properties.get("techniques", [])
            for tech in techs:
                tech_counts[tech] = tech_counts.get(tech, 0) + 1

        # 5. Path/Chain Statistics
        total_paths = len(self.paths)
        total_chains = len(self.chains)
        avg_path_length = sum(len(p.hops) for p in self.paths) / total_paths if total_paths > 0 else 0.0

        return {
            "node_statistics": node_counts,
            "edge_statistics": edge_counts,
            "stage_statistics": stage_counts,
            "attack_statistics": tech_counts,
            "chain_statistics": {
                "total_paths": total_paths,
                "total_chains": total_chains,
                "average_path_length": avg_path_length
            }
        }
