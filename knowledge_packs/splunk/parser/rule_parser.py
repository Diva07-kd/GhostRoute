"""
GhostRoute — Splunk Rule Ingestion Parser Coordinator
========================================================
Coordinates metadata, SPL, story, risk, and ATT&CK parsers to build SplunkRules.
"""

from __future__ import annotations

from typing import Any, Dict

from knowledge_packs.splunk.models import SplunkRule
from knowledge_packs.splunk.parser.metadata_parser import SplunkMetadataParser
from knowledge_packs.splunk.parser.spl_parser import SplunkSplParser
from knowledge_packs.splunk.parser.story_parser import SplunkStoryParser
from knowledge_packs.splunk.parser.risk_parser import SplunkRiskParser
from knowledge_packs.splunk.parser.attack_parser import SplunkAttackParser


class SplunkRuleParser:
    """Orchestrates parsing of raw dictionary rule structures."""

    def __init__(self) -> None:
        self.metadata_parser = SplunkMetadataParser()
        self.spl_parser = SplunkSplParser()
        self.story_parser = SplunkStoryParser()
        self.risk_parser = SplunkRiskParser()
        self.attack_parser = SplunkAttackParser()

    def parse_rule(self, data: Dict[str, Any]) -> SplunkRule:
        """Parse raw dictionary data into an SplunkRule instance."""
        meta = self.metadata_parser.extract_metadata(data)
        search = self.spl_parser.parse_search(data)
        stories = self.story_parser.parse_stories(data)
        risk = self.risk_parser.parse_risk(data)
        attack_techniques, attack_tactics = self.attack_parser.parse_attack(data)

        return SplunkRule(
            id=meta["id"],
            name=meta["name"],
            description=meta["description"],
            author=meta["author"],
            version=meta["version"],
            created=meta["created"],
            updated=meta["updated"],
            license=meta["license"],
            status=meta["status"],
            severity=meta["severity"],
            risk=risk,
            search=search,
            stories=stories,
            references=meta["references"],
            tags=meta["tags"],
            false_positives=meta["false_positives"],
            investigation_guide=meta["investigation_guide"],
            data_models=meta["data_models"],
            required_fields=meta["required_fields"],
            attack_techniques=attack_techniques,
            attack_tactics=attack_tactics,
        )
