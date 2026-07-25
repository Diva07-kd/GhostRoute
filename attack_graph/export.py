"""
GhostRoute — Attack Graph Exporter
====================================
Serializes AttackGraphs and reconstructed paths to Mermaid, DOT, GraphML, GEXF, JSON, and Markdown.
"""

from __future__ import annotations

import io
import json
import networkx as nx
from typing import List
from attack_graph.models import AttackGraph, AttackPath


class AttackGraphExporter:
    """
    Handles file format generation for attack graph analytics and visualization.
    """

    def export_json(self, graph: AttackGraph) -> str:
        """Export AttackGraph to raw JSON format."""
        return graph.model_dump_json(indent=2)

    def _sanitize_for_xml(self, nx_graph: nx.MultiDiGraph) -> nx.MultiDiGraph:
        g_copy = nx_graph.copy()
        for _, n_data in g_copy.nodes(data=True):
            for k, v in list(n_data.items()):
                if v is None:
                    del n_data[k]
                elif isinstance(v, (list, set)):
                    n_data[k] = ",".join(str(x) for x in v)
                elif isinstance(v, dict):
                    n_data[k] = json.dumps(v)
                elif not isinstance(v, (int, float, str, bool)):
                    n_data[k] = str(v)
        for _, _, _, e_data in g_copy.edges(keys=True, data=True):
            for k, v in list(e_data.items()):
                if v is None:
                    del e_data[k]
                elif isinstance(v, (list, set)):
                    e_data[k] = ",".join(str(x) for x in v)
                elif isinstance(v, dict):
                    e_data[k] = json.dumps(v)
                elif not isinstance(v, (int, float, str, bool)):
                    e_data[k] = str(v)
        return g_copy

    def export_graphml(self, nx_graph: nx.MultiDiGraph) -> str:
        """Export graph using standard GraphML format."""
        g_copy = self._sanitize_for_xml(nx_graph)
        return "\n".join(nx.generate_graphml(g_copy))

    def export_gexf(self, nx_graph: nx.MultiDiGraph) -> str:
        """Export graph using GEXF XML format."""
        g_copy = self._sanitize_for_xml(nx_graph)
        return "\n".join(nx.generate_gexf(g_copy))


    def export_dot(self, graph: AttackGraph) -> str:
        """Export graph to Graphviz DOT format."""
        lines = ["digraph AttackGraph {", "  node [shape=box, style=filled, color=lightgrey];"]

        # Declare nodes
        for node in graph.nodes:
            lbl = f"{node.name}\\n({node.node_type})"
            lines.append(f'  "{node.id}" [label="{lbl}"];')

        # Declare edges
        for edge in graph.edges:
            lines.append(f'  "{edge.source_ref}" -> "{edge.target_ref}" [label="{edge.relationship_type}"];')

        lines.append("}")
        return "\n".join(lines)

    def export_mermaid(self, graph: AttackGraph) -> str:
        """Export graph to Mermaid flowchart diagram format."""
        lines = ["graph TD"]
        seen_nodes = set()

        # Nodes declaration
        for node in graph.nodes:
            clean_name = node.name.replace('"', "'").replace("[", "(").replace("]", ")")
            lines.append(f'  {node.id.replace("-", "_")}["{clean_name}<br>({node.node_type})"]')

        # Edges declaration
        for edge in graph.edges:
            src = edge.source_ref.replace("-", "_")
            dst = edge.target_ref.replace("-", "_")
            lines.append(f'  {src} -->|"{edge.relationship_type}"| {dst}')

        return "\n".join(lines)

    def export_markdown_summary(self, paths: List[AttackPath], graph: AttackGraph) -> str:
        """Generate a Markdown report detailing the reconstructed attack paths."""
        nodes_map = {n.id: n for n in graph.nodes}
        lines = ["# Attack Graph Traversal Path Summary", ""]

        for idx, path in enumerate(paths):
            lines.append(f"### Path [{idx}]: Rank Score {path.path_rank:.2f} (Confidence: {path.confidence_score}%)")
            lines.append(f"* **Consistency:** {'Timeline Consistent' if path.timeline_consistent else 'Inconsistent Time Order'}")
            lines.append("* **Execution Flow:**")
            
            flow_steps = []
            for hop in path.hops:
                node = nodes_map.get(hop)
                if node:
                    flow_steps.append(f"`{node.name}` ({node.node_type})")
            
            lines.append("  " + " ➔ ".join(flow_steps))
            lines.append("")

        return "\n".join(lines)
