"""
GhostRoute — Telemetry Exporter
==================================
Formats and serializes canonical telemetry databases in JSON, CSV, YAML, and Markdown.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Dict, List
import yaml

from telemetry.models import CanonicalTelemetry, TimelineEvent


class TelemetryExporter:
    """
    Renders telemetry profiles and timelines into standard reporting formats.
    """

    def __init__(self, events: Dict[str, CanonicalTelemetry], timeline: List[TimelineEvent]) -> None:
        self.events = events
        self.timeline = timeline

    def export_json(self, data_type: str = "events") -> str:
        """Export telemetry to JSON string."""
        if data_type == "events":
            data = [ev.model_dump() for ev in self.events.values()]
        elif data_type == "timeline":
            data = [t.model_dump() for t in self.timeline]
        else:
            raise ValueError(f"Unsupported JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_yaml(self, data_type: str = "events") -> str:
        """Export telemetry to YAML string."""
        if data_type == "events":
            data = {ev.id: ev.model_dump() for ev in self.events.values()}
        elif data_type == "timeline":
            data = [t.model_dump() for t in self.timeline]
        else:
            raise ValueError(f"Unsupported YAML export data type: {data_type}")
        return yaml.dump(data, default_flow_style=False)

    def export_csv(self, data_type: str = "events") -> str:
        """Export telemetry to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "events":
            writer.writerow(["Event UUID", "Timestamp", "Host", "User", "Process Executable", "Vendor Source", "ATT&CK Techniques"])
            for ev in self.events.values():
                writer.writerow([
                    ev.id,
                    ev.timestamp,
                    ev.host,
                    ev.user or "none",
                    ev.process_path or "none",
                    ev.vendor_source,
                    ";".join(ev.mapped_techniques),
                ])
        elif data_type == "timeline":
            writer.writerow(["Timestamp", "Entity", "Action", "Evidence ID", "Detection Trigger", "ATT&CK Techniques"])
            for t in self.timeline:
                writer.writerow([
                    t.timestamp,
                    t.entity_name,
                    t.action,
                    t.evidence_id,
                    t.detection_name or "none",
                    ";".join(t.techniques),
                ])
        else:
            raise ValueError(f"Unsupported CSV export data type: {data_type}")

        return output.getvalue()

    def export_markdown(self) -> str:
        """Export timelines to Markdown table documentation."""
        output = io.StringIO()
        output.write("# Canonical Incident Chronological Timeline\n\n")
        output.write("| Timestamp | Entity Target | Action Event | Source Adapter | ATT&CK Vectors |\n")
        output.write("| :--- | :--- | :--- | :--- | :--- |\n")

        for t in self.timeline:
            output.write(f"| {t.timestamp} | `{t.entity_name}` | **{t.action}** | {t.vendor_source.upper()} | `{', '.join(t.techniques) if t.techniques else 'none'}` |\n")

        return output.getvalue()
