"""
GhostRoute — Windows Event Knowledge Pack Engine
==================================================
Coordinates event dictionary registries, validation checks, query services,
statistics compiling, relationship lookups, and JSON/CSV/YAML/Markdown exporters.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

import structlog

from ghostroute.knowledge.base import BaseKnowledgePack
from ghostroute.knowledge.models import PackConfig, PackMetadata, PackStatus
from knowledge_packs.windows_events.models import WindowsEventMetadata
from knowledge_packs.windows_events.parser.event_dictionary import EventDictionary
from knowledge_packs.windows_events.parser.field_dictionary import FieldDictionary
from knowledge_packs.windows_events.parser.loader import WindowsEventLoader
from knowledge_packs.windows_events.parser.relationship_builder import RelationshipBuilder
from knowledge_packs.windows_events.parser.validator import WindowsEventValidator
from knowledge_packs.windows_events.query import WindowsEventQueryService
from knowledge_packs.windows_events.statistics import WindowsEventStatistics

log = structlog.get_logger(__name__)


class WindowsEventKnowledgePack(BaseKnowledgePack):
    """
    Windows Event Knowledge Pack coordinating Event ID lookups and mappings.
    """

    def __init__(
        self,
        metadata: PackMetadata,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata = metadata

        # Dictionaries & Parsers
        self.dictionary = EventDictionary()
        self.fields = FieldDictionary()
        self.loader = WindowsEventLoader(dictionary=self.dictionary)
        self.relationships = RelationshipBuilder()
        self.validator = WindowsEventValidator()

        # Services
        self.query_service = WindowsEventQueryService(dictionary=self.dictionary)
        self.stats_service = WindowsEventStatistics(dictionary=self.dictionary)

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        log.info("windows_events_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.status = PackStatus.UNLOADED
        return True

    def validate_contents(self) -> List[str]:
        """
        Validate all registered events for schema errors or broken linkages.
        """
        errors = []
        for event in self.dictionary.list_all_events():
            event_errors = self.validator.validate_event(event)
            if event_errors:
                errors.extend([f"[{event.event_id}] {err}" for err in event_errors])
        return errors

    # =======================================================================
    # Exporter APIs
    # =======================================================================

    def export_json(self, data_type: str) -> str:
        """Export Windows Event database to JSON string."""
        if data_type == "events":
            data = [e.model_dump() for e in self.dictionary.list_all_events()]
        elif data_type == "statistics":
            data = self.stats_service.get_statistics()
        else:
            raise ValueError(f"Unsupported JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_yaml(self, data_type: str) -> str:
        """Export Windows Event database to YAML string."""
        if data_type == "events":
            data = {e.event_id: e.model_dump() for e in self.dictionary.list_all_events()}
        elif data_type == "statistics":
            data = self.stats_service.get_statistics()
        else:
            raise ValueError(f"Unsupported YAML export data type: {data_type}")
        return yaml.dump(data, default_flow_style=False)

    def export_csv(self, data_type: str) -> str:
        """Export Windows Event database to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "events":
            writer.writerow(["Event ID", "Provider", "Channel", "Severity", "Description", "ATT&CK Techniques"])
            for e in self.dictionary.list_all_events():
                techs = ";".join(e.attack.techniques) if e.attack else ""
                writer.writerow([
                    e.event_id,
                    e.provider,
                    e.channel,
                    e.severity,
                    e.description,
                    techs,
                ])
        elif data_type == "statistics":
            stats = self.stats_service.get_statistics()
            writer.writerow(["Metric", "Value"])
            for key, val in stats.items():
                if not isinstance(val, (dict, list)):
                    writer.writerow([key, val])
        else:
            raise ValueError(f"Unsupported CSV export data type: {data_type}")

        return output.getvalue()

    def export_markdown(self) -> str:
        """Export Windows Event database to Markdown documentation file."""
        output = io.StringIO()
        output.write("# Windows Event Reference Dictionary\n\n")

        for e in sorted(self.dictionary.list_all_events(), key=lambda x: int(x.event_id) if x.event_id.isdigit() else 99999):
            output.write(f"## Event ID {e.event_id} — {e.description}\n\n")
            output.write(f"* **Provider:** `{e.provider}`\n")
            output.write(f"* **Channel:** `{e.channel}`\n")
            output.write(f"* **Severity:** `{e.severity}`\n")
            output.write(f"* **Typical Frequency:** `{e.typical_frequency}`\n\n")
            
            output.write("### Trigger Conditions\n")
            output.write(f"{e.trigger_conditions}\n\n")

            output.write("### Recommended Investigation Steps\n")
            for step in e.recommended_investigation:
                output.write(f"1. {step}\n")
            output.write("\n")

            if e.attack:
                output.write("### ATT&CK Mappings\n")
                output.write(f"* **Data Source:** `{e.attack.data_source}`\n")
                output.write(f"* **Data Component:** `{e.attack.data_component}`\n")
                output.write(f"* **Technique IDs:** `{', '.join(e.attack.techniques)}`\n\n")
            
            output.write("---\n\n")

        return output.getvalue()
