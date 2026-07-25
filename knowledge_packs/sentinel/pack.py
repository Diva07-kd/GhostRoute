"""
GhostRoute — Microsoft Sentinel Knowledge Pack Engine
======================================================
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
from knowledge_packs.sentinel.models import SentinelRule
from knowledge_packs.sentinel.parser.entity_dictionary import EntityDictionary
from knowledge_packs.sentinel.parser.loader import SentinelRuleLoader
from knowledge_packs.sentinel.parser.relationship_builder import SentinelRelationshipBuilder
from knowledge_packs.sentinel.parser.rule_dictionary import RuleDictionary
from knowledge_packs.sentinel.parser.validator import SentinelRuleValidator
from knowledge_packs.sentinel.query import SentinelQueryService
from knowledge_packs.sentinel.statistics import SentinelStatistics

log = structlog.get_logger(__name__)


class SentinelKnowledgePack(BaseKnowledgePack):
    """
    Microsoft Sentinel Knowledge Pack coordinating parsing and cross-pack mappings for Sentinel content.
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
        self.rule_dict = RuleDictionary()
        self.entity_dict = EntityDictionary()
        self.loader = SentinelRuleLoader(dictionary=self.rule_dict)
        self.relationships = SentinelRelationshipBuilder(dictionary=self.rule_dict)
        self.validator = SentinelRuleValidator()

        # Services
        self.query_service = SentinelQueryService(
            rule_dict=self.rule_dict,
            entity_dict=self.entity_dict,
            relationships=self.relationships,
        )
        self.stats_service = SentinelStatistics(rule_dict=self.rule_dict)

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        log.info("sentinel_pack_initialized_successfully")
        return True

    def load(self) -> bool:
        self.status = PackStatus.ACTIVE
        return True

    def unload(self) -> bool:
        self.status = PackStatus.UNLOADED
        return True

    def validate_contents(self) -> List[str]:
        """
        Validate all registered rules for syntax errors or broken references.
        """
        errors = []
        for rule in self.rule_dict.list_all_rules():
            rule_errors = self.validator.validate_rule(rule)
            if rule_errors:
                errors.extend(rule_errors)
        return errors

    # =======================================================================
    # Exporter APIs
    # =======================================================================

    def export_json(self, data_type: str) -> str:
        """Export Sentinel content to JSON string."""
        if data_type == "rules":
            data = [r.model_dump() for r in self.rule_dict.list_all_rules()]
        elif data_type == "statistics":
            data = self.stats_service.get_statistics(relationships=self.relationships)
        else:
            raise ValueError(f"Unsupported JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_yaml(self, data_type: str) -> str:
        """Export Sentinel content to YAML string."""
        if data_type == "rules":
            data = {r.id: r.model_dump() for r in self.rule_dict.list_all_rules()}
        elif data_type == "statistics":
            data = self.stats_service.get_statistics(relationships=self.relationships)
        else:
            raise ValueError(f"Unsupported YAML export data type: {data_type}")
        return yaml.dump(data, default_flow_style=False)

    def export_csv(self, data_type: str) -> str:
        """Export Sentinel content to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "rules":
            writer.writerow(["Rule ID", "Name", "Severity", "Rule Type", "ATT&CK Techniques"])
            for r in self.rule_dict.list_all_rules():
                writer.writerow([
                    r.id,
                    r.name,
                    r.severity,
                    r.rule_type,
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
        """Export Sentinel rules to Markdown documentation file."""
        output = io.StringIO()
        output.write("# Microsoft Sentinel Rules Reference Dictionary\n\n")

        for r in sorted(self.rule_dict.list_all_rules(), key=lambda x: x.name):
            output.write(f"## Rule: {r.name}\n\n")
            output.write(f"* **Rule ID:** `{r.id}`\n")
            output.write(f"* **Severity:** `{r.severity}`\n")
            output.write(f"* **Rule Type:** `{r.rule_type}`\n")
            output.write(f"* **Author:** `{r.author or 'Unknown'}`\n\n")

            output.write("### Description\n")
            output.write(f"{r.description}\n\n")

            output.write("### Detection KQL Query\n")
            output.write("```kql\n")
            output.write(f"{r.query.query}\n")
            output.write("```\n\n")

            if r.attack_techniques:
                output.write("### Mapped ATT&CK Context\n")
                output.write(f"* **Technique IDs:** `{', '.join(r.attack_techniques)}`\n")
                output.write(f"* **Tactics:** `{', '.join(r.attack_tactics)}`\n\n")

            if r.entity_mappings:
                output.write("### Entity Mappings\n")
                for m in r.entity_mappings:
                    output.write(f"* **Entity Type:** `{m.entity_type}`\n")
                    for k, v in m.field_mappings.items():
                        output.write(f"  * `{k}` maps to column `{v}`\n")
                output.write("\n")

            output.write("---\n\n")

        return output.getvalue()
