"""
GhostRoute — MITRE ATT&CK Knowledge Exporter
"""

from __future__ import annotations

import csv
import io
import json
import networkx as nx
from typing import Dict, Any, List
from .models import AttackBundle
from .graph_builder import ATTACKGraphBuilder


class ATTACKExporter:
    """
    Exports parsed ATT&CK structures into structured formats (JSON, MD, HTML, CSV, GraphML, Neo4j CSV).
    """

    def __init__(self, graph_builder: ATTACKGraphBuilder):
        self.graph_builder = graph_builder

    def export_json(self, bundle: AttackBundle) -> str:
        """
        Serializes bundle to JSON string.
        """
        return bundle.model_dump_json(indent=2)

    def export_markdown(self, bundle: AttackBundle) -> str:
        """
        Generates Markdown reference index tables.
        """
        md = ["# MITRE ATT&CK Enterprise Reference Index\n"]
        md.append(f"**Version:** {bundle.version.version} | **Hash:** {bundle.version.bundle_hash}\n")
        
        # Tactics Table
        md.append("## Mapped Tactics\n")
        md.append("| Tactic ID | Name | Shortname |")
        md.append("| :--- | :--- | :--- |")
        for tac in sorted(bundle.tactics.values(), key=lambda x: x.id):
            md.append(f"| {tac.id} | {tac.name} | {tac.short_name} |")
        md.append("\n")

        # Techniques Table (Limit to first 100 for brevity in strings)
        md.append("## Techniques Sample Index\n")
        md.append("| Technique ID | Name | Platforms | Tactics |")
        md.append("| :--- | :--- | :--- | :--- |")
        for tech in sorted(bundle.techniques.values(), key=lambda x: x.id)[:100]:
            plat_str = ", ".join(tech.platforms)
            phase_str = ", ".join(phase.phase_name for phase in tech.kill_chain_phases)
            md.append(f"| {tech.id} | {tech.name} | {plat_str} | {phase_str} |")

        return "\n".join(md)

    def export_html(self, bundle: AttackBundle) -> str:
        """
        Renders HTML table interface.
        """
        html = [
            "<html><head><style>",
            "body { font-family: sans-serif; padding: 20px; }",
            "table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }",
            "th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }",
            "th { background-color: #f2f2f2; }",
            "</style></head><body>",
            f"<h1>MITRE ATT&CK Enterprise (v{bundle.version.version})</h1>"
        ]

        # Tactics
        html.append("<h2>Tactics</h2><table><tr><th>ID</th><th>Name</th><th>Short Name</th></tr>")
        for tac in bundle.tactics.values():
            html.append(f"<tr><td>{tac.id}</td><td>{tac.name}</td><td>{tac.short_name}</td></tr>")
        html.append("</table>")

        # Techniques (top 100)
        html.append("<h2>Techniques</h2><table><tr><th>ID</th><th>Name</th><th>Platforms</th></tr>")
        for tech in list(bundle.techniques.values())[:100]:
            html.append(f"<tr><td>{tech.id}</td><td>{tech.name}</td><td>{', '.join(tech.platforms)}</td></tr>")
        html.append("</table></body></html>")

        return "\n".join(html)

    def export_csv(self, bundle: AttackBundle) -> str:
        """
        Generates technique summary details in standard CSV format.
        """
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Technique ID", "Name", "Platforms", "Tactics", "Description"])
        
        for tech in bundle.techniques.values():
            plat_str = ",".join(tech.platforms)
            phase_str = ",".join(phase.phase_name for phase in tech.kill_chain_phases)
            writer.writerow([tech.id, tech.name, plat_str, phase_str, tech.description[:200] + "..."])
            
        return output.getvalue()

    def export_graphml(self, bundle: AttackBundle) -> str:
        """
        Generates GraphML XML string of the relationships.
        """
        g = self.graph_builder.build_graph(bundle)
        output = io.BytesIO()
        nx.write_graphml(g, output)
        return output.getvalue().decode("utf-8")

    def export_neo4j_csv(self, bundle: AttackBundle) -> Dict[str, str]:
        """
        Generates Nodes and Edges CSV files suitable for direct import into Neo4j graph databases.
        """
        # Node CSV
        node_out = io.StringIO()
        node_writer = csv.writer(node_out)
        node_writer.writerow(["id:ID", "name", "type", ":LABEL"])
        
        # Edge CSV
        edge_out = io.StringIO()
        edge_writer = csv.writer(edge_out)
        edge_writer.writerow([":START_ID", ":END_ID", "type", ":TYPE"])

        # Add Nodes
        for tac in bundle.tactics.values():
            node_writer.writerow([tac.id, tac.name, "tactic", "Tactic;AttackObject"])
        for tech in bundle.techniques.values():
            node_writer.writerow([tech.id, tech.name, "technique", "Technique;AttackObject"])
        for grp in bundle.groups.values():
            node_writer.writerow([grp.id, grp.name, "group", "Group;AttackObject"])
        for mw in bundle.malware.values():
            node_writer.writerow([mw.id, mw.name, "malware", "Malware;AttackObject"])
        for tl in bundle.tools.values():
            node_writer.writerow([tl.id, tl.name, "tool", "Tool;AttackObject"])
        for cmp in bundle.campaigns.values():
            node_writer.writerow([cmp.id, cmp.name, "campaign", "Campaign;AttackObject"])
        for mit in bundle.mitigations.values():
            node_writer.writerow([mit.id, mit.name, "mitigation", "Mitigation;AttackObject"])

        # Add Edges
        for rel in bundle.relationships:
            # Check source and target exist
            edge_writer.writerow([rel.source_ref, rel.target_ref, rel.type, rel.type.upper()])

        return {
            "nodes_csv": node_out.getvalue(),
            "edges_csv": edge_out.getvalue()
        }
