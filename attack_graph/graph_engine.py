"""
GhostRoute — Attack Graph Engine
===================================
Maintains in-memory graph states using Pydantic models and NetworkX representations.
"""

from __future__ import annotations

import networkx as nx
from typing import Dict, List, Optional, Tuple
from attack_graph.models import AttackNode, AttackEdge, AttackGraph


class AttackGraphEngine:
    """
    Manages the active Attack Graph instances and exposes neighborhood queries.
    """

    def __init__(self) -> None:
        self._model_graph = AttackGraph()
        self._nx_graph = nx.MultiDiGraph()
        self._nodes_map: Dict[str, AttackNode] = {}
        self._edges_map: Dict[str, AttackEdge] = {}

    def set_graph(self, attack_graph: AttackGraph) -> None:
        """Load and synchronize the AttackGraph model and NetworkX graph."""
        self._model_graph = attack_graph
        self._nx_graph = nx.MultiDiGraph()
        self._nodes_map = {node.id: node for node in attack_graph.nodes}
        self._edges_map = {edge.id: edge for edge in attack_graph.edges}

        # Build NetworkX representation
        for node in attack_graph.nodes:
            self._nx_graph.add_node(
                node.id,
                node_type=node.node_type,
                name=node.name,
                **node.properties
            )

        for edge in attack_graph.edges:
            self._nx_graph.add_edge(
                edge.source_ref,
                edge.target_ref,
                key=edge.id,
                relationship_type=edge.relationship_type,
                **edge.properties
            )

    def get_graph(self) -> AttackGraph:
        """Return the loaded AttackGraph Pydantic model."""
        return self._model_graph

    def get_nx_graph(self) -> nx.MultiDiGraph:
        """Return the internal NetworkX MultiDiGraph."""
        return self._nx_graph

    def get_node(self, node_id: str) -> Optional[AttackNode]:
        """Find a node by its STIX-like ID."""
        return self._nodes_map.get(node_id)

    def get_edge(self, edge_id: str) -> Optional[AttackEdge]:
        """Find an edge by its UUID relation ID."""
        return self._edges_map.get(edge_id)

    def get_neighbors(self, node_id: str) -> List[AttackNode]:
        """Get all adjacent nodes (successors in directed layout)."""
        if not self._nx_graph.has_node(node_id):
            return []
        successors = list(self._nx_graph.successors(node_id))
        return [self._nodes_map[sid] for sid in successors if sid in self._nodes_map]

    def get_incoming(self, node_id: str) -> List[Tuple[AttackNode, AttackEdge]]:
        """Get all incoming edges and their source nodes."""
        if not self._nx_graph.has_node(node_id):
            return []
        
        results = []
        for src, _, key, data in self._nx_graph.in_edges(node_id, keys=True, data=True):
            src_node = self._nodes_map.get(src)
            edge_obj = self._edges_map.get(key)
            if src_node and edge_obj:
                results.append((src_node, edge_obj))
        return results

    def get_outgoing(self, node_id: str) -> List[Tuple[AttackNode, AttackEdge]]:
        """Get all outgoing edges and their destination nodes."""
        if not self._nx_graph.has_node(node_id):
            return []

        results = []
        for _, dst, key, data in self._nx_graph.out_edges(node_id, keys=True, data=True):
            dst_node = self._nodes_map.get(dst)
            edge_obj = self._edges_map.get(key)
            if dst_node and edge_obj:
                results.append((dst_node, edge_obj))
        return results

    def list_nodes_by_type(self, node_type: str) -> List[AttackNode]:
        """List all nodes of a specific type (case-insensitive)."""
        clean_type = node_type.lower()
        return [n for n in self._model_graph.nodes if n.node_type.lower() == clean_type]

    def clear(self) -> None:
        """Reset the graph database."""
        self._model_graph = AttackGraph()
        self._nx_graph.clear()
        self._nodes_map.clear()
        self._edges_map.clear()
