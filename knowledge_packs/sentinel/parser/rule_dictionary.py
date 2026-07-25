"""
GhostRoute — Microsoft Sentinel Rule Dictionary Index
========================================================
Central index mapping rule UUIDs to parsed SentinelRule models.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.sentinel.models import SentinelRule


class RuleDictionary:
    """Central index of all parsed Sentinel rules."""

    def __init__(self) -> None:
        self.rules: Dict[str, SentinelRule] = {}

    def register_rule(self, rule: SentinelRule) -> None:
        self.rules[rule.id.lower()] = rule

    def get_rule(self, rule_id: str) -> Optional[SentinelRule]:
        return self.rules.get(rule_id.lower())

    def list_all_rules(self) -> List[SentinelRule]:
        return list(self.rules.values())
