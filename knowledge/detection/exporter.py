"""
GhostRoute — Rule Exporter Utility
"""

from __future__ import annotations

import csv
import io
import json
from typing import Dict, Any, List
from .models import DetectionBundle, CanonicalRule


class DetectionExporter:
    """
    Exports normalized CanonicalRules to standard schemas (JSON, Markdown, HTML, CSV, GraphML, Neo4j CSV).
    """

    def export_json(self, bundle: DetectionBundle) -> str:
        return bundle.model_dump_json(indent=2)

    def export_markdown(self, bundle: DetectionBundle) -> str:
        out = ["# GhostRoute Detection Rules Summary\n"]
        for rule in bundle.rules.values():
            out.append(f"## {rule.title} ({rule.id})")
            out.append(f"* **Provider:** {rule.provider}")
            out.append(f"* **Severity:** {rule.severity.upper()}")
            out.append(f"* **Status:** {rule.status}")
            out.append(f"* **Description:** {rule.description}")
            out.append(f"* **MITRE Techniques:** {', '.join(rule.mitre_techniques)}")
            out.append(f"* **Detection Logic:**\n```\n{rule.detection_logic}\n```\n")
        return "\n".join(out)

    def export_html(self, bundle: DetectionBundle) -> str:
        out = ["<html><body><h1>Enterprise Detection Rules</h1><ul>"]
        for rule in bundle.rules.values():
            out.append(f"<li><strong>{rule.title}</strong> - {rule.provider} ({rule.severity})</li>")
        out.append("</ul></body></html>")
        return "".join(out)

    def export_csv(self, bundle: DetectionBundle) -> str:
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Rule ID", "Title", "Provider", "Severity", "Techniques", "Logic"])
        for rule in bundle.rules.values():
            writer.writerow([
                rule.id,
                rule.title,
                rule.provider,
                rule.severity,
                ",".join(rule.mitre_techniques),
                rule.detection_logic
            ])
        return output.getvalue()

    def export_graphml(self, bundle: DetectionBundle) -> str:
        out = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
            '  <graph id="G" edgedefault="directed">'
        ]
        for rule in bundle.rules.values():
            out.append(f'    <node id="{rule.id}"><data key="label">{rule.title}</data></node>')
            for tech in rule.mitre_techniques:
                out.append(f'    <node id="{tech}"><data key="label">{tech}</data></node>')
                out.append(f'    <edge source="{rule.id}" target="{tech}"/>')
        out.append("  </graph>")
        out.append("</graphml>")
        return "\n".join(out)

    def export_neo4j_csv(self, bundle: DetectionBundle) -> Dict[str, str]:
        node_out = io.StringIO()
        node_writer = csv.writer(node_out)
        node_writer.writerow(["ruleId:ID", "title", "provider", "severity", ":LABEL"])
        
        rel_out = io.StringIO()
        rel_writer = csv.writer(rel_out)
        rel_writer.writerow([":START_ID", ":END_ID", ":TYPE"])

        for rule in bundle.rules.values():
            node_writer.writerow([rule.id, rule.title, rule.provider, rule.severity, "DetectionRule"])
            for tech in rule.mitre_techniques:
                rel_writer.writerow([rule.id, tech, "DETECTS"])

        return {
            "nodes_csv": node_out.getvalue(),
            "relationships_csv": rel_out.getvalue()
        }
