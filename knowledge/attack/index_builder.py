"""
GhostRoute — MITRE ATT&CK High-Performance Index Builder
"""

from __future__ import annotations

from typing import Dict, List, Set, Any
from .models import AttackBundle


class ATTACKIndexBuilder:
    """
    Builds lookup indexes for O(1) searches.
    """

    def __init__(self):
        self.by_tactic: Dict[str, List[Any]] = {}
        self.by_platform: Dict[str, List[Any]] = {}
        self.by_permission: Dict[str, List[Any]] = {}
        self.by_keyword: Dict[str, Set[str]] = {} # keyword -> set of object IDs

    def rebuild_indexes(self, bundle: AttackBundle) -> None:
        """
        Calculates indexes for tactics, platforms, permissions, and keywords.
        """
        self.by_tactic.clear()
        self.by_platform.clear()
        self.by_permission.clear()
        self.by_keyword.clear()

        # Index Techniques
        for tech in bundle.techniques.values():
            # 1. Index Tactic Kill Chains
            for phase in tech.kill_chain_phases:
                t_key = phase.phase_name.lower().replace(" ", "-")
                if t_key not in self.by_tactic:
                    self.by_tactic[t_key] = []
                self.by_tactic[t_key].append(tech)

            # 2. Index Platforms
            for plat in tech.platforms:
                p_key = plat.lower()
                if p_key not in self.by_platform:
                    self.by_platform[p_key] = []
                self.by_platform[p_key].append(tech)

            # 3. Index Permissions
            for perm in tech.permissions_required:
                pm_key = perm.lower()
                if pm_key not in self.by_permission:
                    self.by_permission[pm_key] = []
                self.by_permission[pm_key].append(tech)

            # 4. Keyword Index
            words = set(tech.name.lower().split() + tech.description.lower().split())
            for word in words:
                clean_word = "".join(c for c in word if c.isalnum())
                if clean_word:
                    if clean_word not in self.by_keyword:
                        self.by_keyword[clean_word] = set()
                    self.by_keyword[clean_word].add(tech.id)
