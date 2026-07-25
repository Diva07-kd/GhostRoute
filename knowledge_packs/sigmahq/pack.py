"""
GhostRoute — SigmaHQ Knowledge Pack Engine
============================================
Coordinates rule dictionary indexes, relationship engines,
cross-pack validation checking, and JSON/CSV/YAML/Markdown exporters.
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
from knowledge_packs.sigmahq.models import SigmaRule
from knowledge_packs.sigmahq.parser.loader import SigmaRuleLoader
from knowledge_packs.sigmahq.parser.relationship_builder import SigmaRelationshipBuilder
from knowledge_packs.sigmahq.parser.rule_dictionary import RuleDictionary
from knowledge_packs.sigmahq.parser.validator import SigmaRuleValidator
from knowledge_packs.sigmahq.query import SigmaQueryService
from knowledge_packs.sigmahq.statistics import SigmaStatistics

log = structlog.get_logger(__name__)


class SigmahqKnowledgePack(BaseKnowledgePack):
    """
    SigmaHQ Knowledge Pack coordinating parsing and cross-pack mappings for Sigma rules.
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
        self.dictionary = RuleDictionary()
        self.loader = SigmaRuleLoader(dictionary=self.dictionary)
        self.relationships = SigmaRelationshipBuilder(dictionary=self.dictionary)
        self.validator = SigmaRuleValidator()

        # Services
        self.query_service = SigmaQueryService(dictionary=self.dictionary, relationships=self.relationships)
        self.stats_service = SigmaStatistics(dictionary=self.dictionary)

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        log.info("sigmahq_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.status = PackStatus.UNLOADED
        return True

    def validate_contents(self) -> List[str]:
        """
        Validate all registered rules for YAML syntax errors or broken references.
        """
        errors = []
        for rule in self.dictionary.list_all_rules():
            rule_errors = self.validator.validate_rule(rule)
            if rule_errors:
                errors.extend(rule_errors)
        return errors

    # =======================================================================
    # Exporter APIs
    # =======================================================================

    def export_json(self, data_type: str) -> str:
        """Export Sigma rules to JSON string."""
        if data_type == "rules":
            data = [r.model_dump() for r in self.dictionary.list_all_rules()]
        elif data_type == "statistics":
            data = self.stats_service.get_statistics(relationships=self.relationships)
        else:
            raise ValueError(f"Unsupported JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_yaml(self, data_type: str) -> str:
        """Export Sigma rules to YAML string."""
        if data_type == "rules":
            data = {r.id: r.model_dump() for r in self.dictionary.list_all_rules()}
        elif data_type == "statistics":
            data = self.stats_service.get_statistics(relationships=self.relationships)
        else:
            raise ValueError(f"Unsupported YAML export data type: {data_type}")
        return yaml.dump(data, default_flow_style=False)

    def export_csv(self, data_type: str) -> str:
        """Export Sigma rules to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "rules":
            writer.writerow(["Rule ID", "Title", "Level", "Status", "Product", "Service", "ATT&CK Techniques"])
            for r in self.dictionary.list_all_rules():
                writer.writerow([
                    r.id,
                    r.title,
                    r.level,
                    r.status,
                    r.logsource.product or "",
                    r.logsource.service or "",
                    ";".join(r.attack_techniques),
                ])
        elif data_type == "statistics":
            stats = self.stats_service.get_statistics(relationships=self.relationships)
            writer.writerow(["Metric", "Value"])
            for key, val in stats.items():
                if not isinstance(val, (dict, list)):
                    writer.writerow([key, val])
        else:
            raise ValueError(f"Unsupported CSV export data type: {data_type}")

        return output.getvalue()

    def export_markdown(self) -> str:
        """Export Sigma rules to Markdown documentation file."""
        output = io.StringIO()
        output.write("# SigmaHQ Rules Reference Dictionary\n\n")

        for r in sorted(self.dictionary.list_all_rules(), key=lambda x: x.title):
            output.write(f"## Rule: {r.title}\n\n")
            output.write(f"* **Rule ID:** `{r.id}`\n")
            output.write(f"* **Level:** `{r.level}`\n")
            output.write(f"* **Status:** `{r.status}`\n")
            output.write(f"* **Author:** `{r.author or 'Unknown'}`\n\n")

            output.write("### Description\n")
            output.write(f"{r.description}\n\n")

            output.write("### Logsource\n")
            output.write(f"* **Product:** `{r.logsource.product or 'Any'}`\n")
            output.write(f"* **Service:** `{r.logsource.service or 'Any'}`\n")
            output.write(f"* **Category:** `{r.logsource.category or 'Any'}`\n\n")

            output.write("### Detection Logic\n")
            output.write("```yaml\n")
            output.write(yaml.dump(r.detection.model_dump(), default_flow_style=False))
            output.write("```\n\n")

            if r.attack_techniques:
                output.write("### Mapped ATT&CK Context\n")
                output.write(f"* **Technique IDs:** `{', '.join(r.attack_techniques)}`\n")
                output.write(f"* **Tactics:** `{', '.join(r.attack_tactics)}`\n\n")

            output.write("---\n\n")

        return output.getvalue()
