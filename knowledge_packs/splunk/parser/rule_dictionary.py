"""
GhostRoute — Splunk Rule Dictionary Index
============================================
Central index mapping rule UUIDs to parsed SplunkRule models.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.splunk.models import SplunkRule


class RuleDictionary:
    """Central index of all parsed Splunk rules."""

    def __init__(self) -> None:
        self.rules: Dict[str, SplunkRule] = {}

    def register_rule(self, rule: SplunkRule) -> None:
        self.rules[rule.id.lower()] = rule

    def get_rule(self, rule_id: str) -> Optional[SplunkRule]:
        return self.rules.get(rule_id.lower())

    def list_all_rules(self) -> List[SplunkRule]:
        return list(self.rules.values())
