"""
GhostRoute — Duplicate Rule Resolver
"""

from __future__ import annotations

from typing import List, Dict, Set, Tuple
from .models import CanonicalRule


class DuplicateRuleResolver:
    """
    Identifies identical or near-duplicate rule configurations across providers.
    """

    def resolve_duplicates(self, rules: List[CanonicalRule]) -> Tuple[List[CanonicalRule], Dict[str, List[str]]]:
        """
        Deduplicates rules. Returns (unique_rules, duplicate_mapping) where mapping has key = master rule ID,
        and value = list of duplicate rule IDs resolved to it.
        """
        unique_rules = []
        duplicate_mapping = {}
        
        seen_logic: Dict[str, str] = {}
        
        for rule in rules:
            logic_sig = rule.detection_logic.strip().lower()
            if logic_sig in seen_logic:
                master_id = seen_logic[logic_sig]
                if master_id not in duplicate_mapping:
                    duplicate_mapping[master_id] = []
                duplicate_mapping[master_id].append(rule.id)
            else:
                seen_logic[logic_sig] = rule.id
                unique_rules.append(rule)

        return unique_rules, duplicate_mapping
