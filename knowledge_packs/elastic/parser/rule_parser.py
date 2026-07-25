"""
GhostRoute — Elastic Rule Ingestion Parser Coordinator
=========================================================
Coordinates metadata, query, and threat parser components to build ElasticRules.
"""

from __future__ import annotations

from typing import Any, Dict

from knowledge_packs.elastic.models import ElasticRule
from knowledge_packs.elastic.parser.metadata_parser import ElasticMetadataParser
from knowledge_packs.elastic.parser.query_parser import ElasticQueryParser
from knowledge_packs.elastic.parser.threat_parser import ElasticThreatParser


class ElasticRuleParser:
    """Orchestrates parsing of raw dictionary rule structures."""

    def __init__(self) -> None:
        self.metadata_parser = ElasticMetadataParser()
        self.query_parser = ElasticQueryParser()
        self.threat_parser = ElasticThreatParser()

    def parse_rule(self, data: Dict[str, Any]) -> ElasticRule:
        """Parse raw dictionary data into an ElasticRule instance."""
        # Elastic rules inside TOML files typically group rule parameters inside [rule]
        rule_data = data.get("rule", data)
        meta = self.metadata_parser.extract_metadata(rule_data)
        query = self.query_parser.parse_query(rule_data)
        
        # Parse threats
        threat_data = rule_data.get("threat", [])
        threats, attack_techniques, attack_tactics = self.threat_parser.parse_threats(threat_data)

        return ElasticRule(
            id=meta["id"],
            name=meta["name"],
            description=meta["description"],
            version=meta["version"],
            revision=meta["revision"],
            created=meta["created"],
            updated=meta["updated"],
            author=meta["author"],
            license=meta["license"],
            severity=meta["severity"],
            risk_score=meta["risk_score"],
            rule_type=meta["rule_type"],
            query=query,
            status=meta["status"],
            tags=meta["tags"],
            references=meta["references"],
            false_positives=meta["false_positives"],
            investigation_guide=meta["investigation_guide"],
            index_patterns=meta["index_patterns"],
            required_fields=meta["required_fields"],
            threats=threats,
            attack_techniques=attack_techniques,
            attack_tactics=attack_tactics,
        )
