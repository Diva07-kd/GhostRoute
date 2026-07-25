"""
GhostRoute — Microsoft Sentinel Rule Ingestion Parser Coordinator
===================================================================
Coordinates metadata, KQL, entity, and threat parsers to build SentinelRules.
"""

from __future__ import annotations

from typing import Any, Dict

from knowledge_packs.sentinel.models import SentinelRule
from knowledge_packs.sentinel.parser.metadata_parser import SentinelMetadataParser
from knowledge_packs.sentinel.parser.kql_parser import SentinelKqlParser
from knowledge_packs.sentinel.parser.entity_parser import SentinelEntityParser
from knowledge_packs.sentinel.parser.threat_parser import SentinelThreatParser


class SentinelRuleParser:
    """Orchestrates parsing of raw dictionary rule structures."""

    def __init__(self) -> None:
        self.metadata_parser = SentinelMetadataParser()
        self.kql_parser = SentinelKqlParser()
        self.entity_parser = SentinelEntityParser()
        self.threat_parser = SentinelThreatParser()

    def parse_rule(self, data: Dict[str, Any]) -> SentinelRule:
        """Parse raw dictionary data into a SentinelRule instance."""
        meta = self.metadata_parser.extract_metadata(data)
        query = self.kql_parser.parse_query(data)
        entities = self.entity_parser.parse_entities(data)
        attack_techniques, attack_tactics = self.threat_parser.parse_threat(data)

        return SentinelRule(
            id=meta["id"],
            name=meta["name"],
            description=meta["description"],
            version=meta["version"],
            author=meta["author"],
            created=meta["created"],
            updated=meta["updated"],
            license=meta["license"],
            severity=meta["severity"],
            alert_name=meta["alert_name"],
            rule_type=meta["rule_type"],
            query=query,
            status=meta["status"],
            required_connectors=meta["required_connectors"],
            references=meta["references"],
            tags=meta["tags"],
            false_positives=meta["false_positives"],
            investigation_guide=meta["investigation_guide"],
            attack_techniques=attack_techniques,
            attack_tactics=attack_tactics,
            entity_mappings=entities,
        )
