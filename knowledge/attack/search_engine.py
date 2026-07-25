"""
GhostRoute — MITRE ATT&CK Search Engine
"""

from __future__ import annotations

import re
from typing import List, Any, Optional
from .object_registry import ObjectRegistry
from .index_builder import ATTACKIndexBuilder


class ATTACKSearchEngine:
    """
    Executes search queries across techniques, software, and groups.
    """

    def __init__(self, registry: ObjectRegistry, index_builder: ATT&CKIndexBuilder):
        self.registry = registry
        self.index_builder = index_builder

    def search(self, query: str) -> List[Any]:
        """
        Executes free-text keyword search across technique name, description, and ID.
        """
        query_clean = query.lower().strip()
        if not query_clean:
            return []

        # Exact match check
        exact_obj = self.registry.get_by_id(query_clean)
        if exact_obj:
            return [exact_obj]

        res = []
        # Search techniques
        for tech in self.registry.get_by_type("technique"):
            if (
                query_clean in tech.id.lower()
                or query_clean in tech.name.lower()
                or query_clean in tech.description.lower()
            ):
                res.append(tech)

        # Search software / groups
        for grp in self.registry.get_by_type("group"):
            if query_clean in grp.name.lower() or (grp.description and query_clean in grp.description.lower()):
                res.append(grp)

        return res

    def search_by_platform(self, platform: str) -> List[Any]:
        return self.index_builder.by_platform.get(platform.lower(), [])

    def search_by_tactic(self, tactic: str) -> List[Any]:
        t_key = tactic.lower().replace(" ", "-")
        return self.index_builder.by_tactic.get(t_key, [])

    def search_by_permission(self, permission: str) -> List[Any]:
        return self.index_builder.by_permission.get(permission.lower(), [])

    def search_by_regex(self, pattern: str) -> List[Any]:
        """
        Filters techniques matching the regex expression on description or name.
        """
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error:
            return []

        res = []
        for tech in self.registry.get_by_type("technique"):
            if rx.search(tech.name) or rx.search(tech.description):
                res.append(tech)
        return res
