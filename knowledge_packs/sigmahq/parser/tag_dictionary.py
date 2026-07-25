"""
GhostRoute — SigmaHQ Tag Index Dictionary
===========================================
Indexes Sigma rules by classification tags (e.g. attack.t1105).
"""

from __future__ import annotations

from typing import Dict, List
from knowledge_packs.sigmahq.models import SigmaRule


class TagDictionary:
    """Indexes rules by specific metadata tag names."""

    def __init__(self) -> None:
        self._tag_to_rules: Dict[str, List[str]] = {}

    def index_rule(self, rule: SigmaRule) -> None:
        for tag in rule.tags:
            self._tag_to_rules.setdefault(tag.lower(), []).append(rule.id)

    def get_rules_for_tag(self, tag: str) -> List[str]:
        return self._tag_to_rules.get(tag.lower(), [])
