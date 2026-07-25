"""
GhostRoute — LOLBAS Knowledge Pack Engine
===========================================
Coordinates LOLBAS binary dictionary registries, relationship engines,
cross-pack validation audits, and JSON/CSV/YAML/Markdown exporters.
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
from knowledge_packs.lolbas.parser.binary_dictionary import BinaryDictionary
from knowledge_packs.lolbas.parser.loader import LolbasLoader
from knowledge_packs.lolbas.parser.relationship_builder import LolbasRelationshipBuilder
from knowledge_packs.lolbas.parser.validator import LolbasValidator
from knowledge_packs.lolbas.query import LolbasQueryService
from knowledge_packs.lolbas.statistics import LolbasStatistics

log = structlog.get_logger(__name__)


class LolbasKnowledgePack(BaseKnowledgePack):
    """
    LOLBAS Knowledge Pack coordinating Living-off-the-Land binary and DLL telemetry lookups.
    """

    def __init__(
        self,
        metadata: PackMetadata,
        pack_dir: Optional[Path] = None,
        config: Optional[PackConfig] = None,
    ) -> None:
        super().__init__(pack_dir=pack_dir, config=config)
        self._metadata = metadata

        # Dictionaries & Engines
        self.dictionary = BinaryDictionary()
        self.loader = LolbasLoader(dictionary=self.dictionary)
        self.relationships = LolbasRelationshipBuilder(dictionary=self.dictionary)
        self.validator = LolbasValidator()

        # Services
        self.query_service = LolbasQueryService(dictionary=self.dictionary, relationships=self.relationships)
        self.stats_service = LolbasStatistics(dictionary=self.dictionary)

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        log.info("lolbas_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.status = PackStatus.UNLOADED
        return True

    def validate_contents(self) -> List[str]:
        """
        Validate all registered LOLBAS entries for schema errors or broken references.
        """
        errors = []
        for entry in self.dictionary.list_all_entries():
            entry_errors = self.validator.validate_entry(entry)
            if entry_errors:
                errors.extend(entry_errors)
        return errors

    # =======================================================================
    # Exporter APIs
    # =======================================================================

    def export_json(self, data_type: str) -> str:
        """Export LOLBAS database to JSON string."""
        if data_type == "binaries":
            data = [b.model_dump() for b in self.dictionary.list_all_entries()]
        elif data_type == "statistics":
            data = self.stats_service.get_statistics()
        else:
            raise ValueError(f"Unsupported JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_yaml(self, data_type: str) -> str:
        """Export LOLBAS database to YAML string."""
        if data_type == "binaries":
            data = {b.name: b.model_dump() for b in self.dictionary.list_all_entries()}
        elif data_type == "statistics":
            data = self.stats_service.get_statistics()
        else:
            raise ValueError(f"Unsupported YAML export data type: {data_type}")
        return yaml.dump(data, default_flow_style=False)

    def export_csv(self, data_type: str) -> str:
        """Export LOLBAS database to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "binaries":
            writer.writerow(["Name", "Display Name", "Type", "Capabilities", "ATT&CK Techniques"])
            for b in self.dictionary.list_all_entries():
                writer.writerow([
                    b.name,
                    b.display_name,
                    b.type,
                    ";".join(b.capabilities),
                    ";".join(b.attack.techniques),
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
        """Export LOLBAS database to Markdown documentation file."""
        output = io.StringIO()
        output.write("# Living-off-the-Land Binaries & DLLs (LOLBAS) Dictionary\n\n")

        for b in sorted(self.dictionary.list_all_entries(), key=lambda x: x.name):
            output.write(f"## Binary: `{b.name}` — {b.display_name}\n\n")
            output.write(f"* **Type:** `{b.type}`\n")
            output.write(f"* **Default Path:** `{b.executable_path}`\n")
            output.write(f"* **Capabilities:** `{', '.join(b.capabilities)}`\n\n")
            
            output.write("### Abuse Overview\n")
            output.write(f"{b.description}\n\n")

            output.write("### Command Examples\n")
            for cmd in b.commands:
                output.write(f"```cmd\n{cmd.command}\n```\n")
                output.write(f"*Description:* {cmd.description}\n\n")

            output.write("### Mapped ATT&CK Context\n")
            output.write(f"* **Data Source:** `{b.attack.data_source}`\n")
            output.write(f"* **Data Component:** `{b.attack.data_component}`\n")
            output.write(f"* **Technique IDs:** `{', '.join(b.attack.techniques)}`\n\n")

            output.write("---\n\n")

        return output.getvalue()
