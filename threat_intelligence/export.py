"""
GhostRoute — Threat Intelligence Exporter
===========================================
Formats and serializes threat intelligence records into CSV, YAML, JSON, Markdown, and STIX 2.1.
"""

from __future__ import annotations

import csv
import io
import json
import yaml
from typing import Any, Dict, List
from threat_intelligence.models import ThreatIntelRecord, ThreatActor, Campaign, MalwareFamily, IOCRelationship
from threat_intelligence.stix_mapper import STIXMapper


class ThreatIntelExporter:
    """
    Serializes threat indicators and relationships into various output formats.
    """

    def __init__(self) -> None:
        self.stix_mapper = STIXMapper()

    def export_json(self, records: List[ThreatIntelRecord]) -> str:
        """Serialize records list to standard JSON string."""
        data = [rec.model_dump() for rec in records]
        return json.dumps(data, indent=2)

    def export_yaml(self, records: List[ThreatIntelRecord]) -> str:
        """Serialize records list to YAML string."""
        data = [rec.model_dump() for rec in records]
        return yaml.safe_dump(data, default_flow_style=False)

    def export_csv(self, records: List[ThreatIntelRecord]) -> str:
        """Serialize records list to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write Header
        writer.writerow([
            "id", "ioc_type", "ioc_value", "confidence", "risk_score",
            "source_providers", "tags", "related_techniques",
            "related_malware", "related_actors", "related_campaigns"
        ])

        for rec in records:
            ind = rec.indicator
            writer.writerow([
                ind.id,
                ind.ioc_type,
                ind.ioc_value,
                ind.confidence,
                ind.risk_score,
                ",".join(ind.source_providers),
                ",".join(ind.tags),
                ",".join(ind.related_techniques),
                ",".join(ind.related_malware),
                ",".join(ind.related_actors),
                ",".join(ind.related_campaigns)
            ])

        return output.getvalue()

    def export_markdown_table(self, records: List[ThreatIntelRecord]) -> str:
        """Generate a clean Markdown table summarizing the records."""
        lines = [
            "| Indicator ID | Type | Value | Risk Score | Confidence | Providers | Techniques |",
            "| --- | --- | --- | --- | --- | --- | --- |"
        ]

        for rec in records:
            ind = rec.indicator
            lines.append(
                f"| {ind.id} | {ind.ioc_type} | `{ind.ioc_value}` | {ind.risk_score} | {ind.confidence}% | "
                f"{', '.join(ind.source_providers)} | {', '.join(ind.related_techniques)} |"
            )

        return "\n".join(lines)

    def export_stix_bundle(
        self,
        records: List[ThreatIntelRecord],
        actors: List[ThreatActor],
        campaigns: List[Campaign],
        malware: List[MalwareFamily],
        relationships: List[IOCRelationship]
    ) -> str:
        """Convert intelligence sets to STIX 2.1 and serialize to JSON."""
        bundle = self.stix_mapper.to_stix_bundle(records, actors, campaigns, malware, relationships)
        return json.dumps(bundle, indent=2)
