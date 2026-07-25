"""
GhostRoute — Elastic Rule Dictionary Index
============================================
Central index mapping rule UUIDs to parsed ElasticRule models.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.elastic.models import ElasticRule


class RuleDictionary:
    """Central index of all parsed Elastic rules."""

    def __init__(self) -> None:
        self.rules: Dict[str, ElasticRule] = {}

    def register_rule(self, rule: ElasticRule) -> None:
        self.rules[rule.id.lower()] = rule

    def get_rule(self, rule_id: str) -> Optional[ElasticRule]:
        return self.rules.get(rule_id.lower())

    def list_all_rules(self) -> List[ElasticRule]:
        return list(self.rules.values())
