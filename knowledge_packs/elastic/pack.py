"""
GhostRoute — Elastic Knowledge Pack Engine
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
from knowledge_packs.elastic.models import ElasticRule
from knowledge_packs.elastic.parser.loader import ElasticRuleLoader
from knowledge_packs.elastic.parser.relationship_builder import ElasticRelationshipBuilder
from knowledge_packs.elastic.parser.rule_dictionary import RuleDictionary
from knowledge_packs.elastic.parser.validator import ElasticRuleValidator
from knowledge_packs.elastic.query import ElasticQueryService
from knowledge_packs.elastic.statistics import ElasticStatistics

log = structlog.get_logger(__name__)


class ElasticKnowledgePack(BaseKnowledgePack):
    """
    Elastic Knowledge Pack coordinating parsing and cross-pack mappings for Elastic rules.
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
        self.loader = ElasticRuleLoader(dictionary=self.dictionary)
        self.relationships = ElasticRelationshipBuilder(dictionary=self.dictionary)
        self.validator = ElasticRuleValidator()

        # Services
        self.query_service = ElasticQueryService(dictionary=self.dictionary, relationships=self.relationships)
        self.stats_service = ElasticStatistics(dictionary=self.dictionary)

    @property
    def metadata(self) -> PackMetadata:
        return self._metadata

    def initialize(self) -> bool:
        log.info("elastic_pack_initialized_successfully")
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
        for rule in self.dictionary.list_all_rules():
            rule_errors = self.validator.validate_rule(rule)
            if rule_errors:
                errors.extend(rule_errors)
        return errors

    # =======================================================================
    # Exporter APIs
    # =======================================================================

    def export_json(self, data_type: str) -> str:
        """Export Elastic rules to JSON string."""
        if data_type == "rules":
            data = [r.model_dump() for r in self.dictionary.list_all_rules()]
        elif data_type == "statistics":
            data = self.stats_service.get_statistics(relationships=self.relationships)
        else:
            raise ValueError(f"Unsupported JSON export data type: {data_type}")
        return json.dumps(data, indent=2)

    def export_yaml(self, data_type: str) -> str:
        """Export Elastic rules to YAML string."""
        if data_type == "rules":
            data = {r.id: r.model_dump() for r in self.dictionary.list_all_rules()}
        elif data_type == "statistics":
            data = self.stats_service.get_statistics(relationships=self.relationships)
        else:
            raise ValueError(f"Unsupported YAML export data type: {data_type}")
        return yaml.dump(data, default_flow_style=False)

    def export_csv(self, data_type: str) -> str:
        """Export Elastic rules to CSV string."""
        output = io.StringIO()
        writer = csv.writer(output)

        if data_type == "rules":
            writer.writerow(["Rule ID", "Name", "Language", "Severity", "Risk Score", "Index Patterns", "ATT&CK Techniques"])
            for r in self.dictionary.list_all_rules():
                writer.writerow([
                    r.id,
                    r.name,
                    r.query.language,
                    r.severity,
                    r.risk_score,
                    ";".join(r.index_patterns),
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
        """Export Elastic rules to Markdown documentation file."""
        output = io.StringIO()
        output.write("# Elastic Rules Reference Dictionary\n\n")

        for r in sorted(self.dictionary.list_all_rules(), key=lambda x: x.name):
            output.write(f"## Rule: {r.name}\n\n")
            output.write(f"* **Rule ID:** `{r.id}`\n")
            output.write(f"* **Severity:** `{r.severity}`\n")
            output.write(f"* **Risk Score:** `{r.risk_score}`\n")
            output.write(f"* **Rule Type:** `{r.rule_type}`\n\n")

            output.write("### Description\n")
            output.write(f"{r.description}\n\n")

            output.write("### Detection Query\n")
            output.write(f"Language: `{r.query.language}`\n")
            output.write("```kql\n")
            output.write(f"{r.query.query}\n")
            output.write("```\n\n")

            if r.attack_techniques:
                output.write("### Mapped ATT&CK Context\n")
                output.write(f"* **Technique IDs:** `{', '.join(r.attack_techniques)}`\n")
                output.write(f"* **Tactics:** `{', '.join(r.attack_tactics)}`\n\n")

            output.write("---\n\n")

        return output.getvalue()
