"""
GhostRoute — Rule Lifecycle Manager
"""

from __future__ import annotations

from typing import List, Dict, Any
from .models import CanonicalRule


class RuleLifecycleManager:
    """
    Manages active rule lifecycles, separating stable, experimental, deprecated, and revoked rules.
    """

    def filter_active_rules(self, rules: List[CanonicalRule]) -> List[CanonicalRule]:
        """
        Returns only the rules that are in active/usable states (stable, production, experimental).
        """
        return [r for r in rules if r.status not in ["deprecated", "revoked", "archived"]]

    def categorize_lifecycle_stages(self, rules: List[CanonicalRule]) -> Dict[str, List[str]]:
        """
        Categorizes rule IDs by their lifecycle status tags.
        """
        categories = {
            "stable": [],
            "experimental": [],
            "deprecated": [],
            "revoked": [],
            "archived": []
        }
        for r in rules:
            status = r.status.strip().lower()
            if status in ["production", "stable"]:
                categories["stable"].append(r.id)
            elif status in categories:
                categories[status].append(r.id)
            else:
                categories["experimental"].append(r.id)
        return categories
