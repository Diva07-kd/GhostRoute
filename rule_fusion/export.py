"""
GhostRoute — Canonical Detection Exporter
===========================================
Formats and serializes unified canonical detections in JSON, CSV, YAML, and Markdown.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Dict, List
import yaml

from rule_fusion.models import CanonicalDetection


class CanonicalDetectionExporter:
    """
    Renders fused canonical detections database into standard reporting formats.
    """

    def __init__(self, detections: Dict[str, CanonicalDetection]) -> None:
        self.detections = detections

    def export_json(self, data_type: str = "detections") -> str:
        """Export canonical detections to JSON string."""
        if data_type == "detections":
            data = [d.model_dump() for d in self.detections.values()]
        else:
            raise ValueError(f"Unsupported JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_yaml(self, data_type: str = "detections") -> str:
        """Export canonical detections to YAML string."""
        if data_type == "detections":
            data = {d.id: d.model_dump() for d in self.detections.values()}
        else:
            raise ValueError(f"Unsupported YAML export data type: {data_type}")
        return yaml.dump(data, default_flow_style=False)

    def export_csv(self, data_type: str = "detections") -> str:
        """Export canonical detections to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "detections":
            writer.writerow(["Canonical ID", "Name", "Category", "Severity", "Confidence Score", "ATT&CK Techniques", "Sources count"])
            for d in self.detections.values():
                writer.writerow([
                    d.id,
                    d.name,
                    d.behavior_category,
                    d.severity,
                    d.confidence.overall_score,
                    ";".join(d.attack_techniques),
                    len(d.sources),
                ])
        else:
            raise ValueError(f"Unsupported CSV export data type: {data_type}")

        return output.getvalue()

    def export_markdown(self) -> str:
        """Export canonical detections to Markdown dictionary documentation."""
        output = io.StringIO()
        output.write("# Canonical Detection Reference Dictionary\n\n")

        for d in sorted(self.detections.values(), key=lambda x: x.name):
            output.write(f"## Canonical Detection: {d.name}\n\n")
            output.write(f"* **Canonical ID:** `{d.id}`\n")
            output.write(f"* **Behavior Category:** `{d.behavior_category}`\n")
            output.write(f"* **Detection Intent:** `{d.detection_intent}`\n")
            output.write(f"* **Severity:** `{d.severity}`\n")
            output.write(f"* **Overall Correlation Confidence:** `{d.confidence.overall_score}%`\n\n")

            output.write("### Description\n")
            output.write(f"{d.description}\n\n")

            output.write("### Telemetry Signatures Map\n")
            output.write(f"* **Event IDs:** `{', '.join(d.telemetry.event_ids) if d.telemetry.event_ids else 'none'}`\n")
            output.write(f"* **OSSEM Fields:** `{', '.join(d.telemetry.ossem_fields) if d.telemetry.ossem_fields else 'none'}`\n")
            output.write(f"* **LOLBAS Binaries:** `{', '.join(d.telemetry.lolbas_binaries) if d.telemetry.lolbas_binaries else 'none'}`\n\n")

            output.write("### Correlating Rule Sources\n")
            for src in d.sources:
                output.write(f"* **{src.vendor.title()}:** `{src.rule_name}` (ID: `{src.rule_id}`)\n")
            output.write("\n")

            output.write("### Correlation Rationale\n")
            output.write(f"{d.confidence.explanation}\n\n")

            output.write("---\n\n")

        return output.getvalue()
