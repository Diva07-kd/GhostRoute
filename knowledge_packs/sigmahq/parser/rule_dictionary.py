"""
GhostRoute — SigmaHQ Rule Dictionary Catalog
==============================================
Central index mapping Rule IDs to parsed SigmaRule models.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.sigmahq.models import SigmaRule


class RuleDictionary:
    """Central index of all parsed Sigma rules."""

    def __init__(self) -> None:
        self.rules: Dict[str, SigmaRule] = {}

    def register_rule(self, rule: SigmaRule) -> None:
        self.rules[rule.id.lower()] = rule

    def get_rule(self, rule_id: str) -> Optional[SigmaRule]:
        return self.rules.get(rule_id.lower())

    def list_all_rules(self) -> List[SigmaRule]:
        return list(self.rules.values())
