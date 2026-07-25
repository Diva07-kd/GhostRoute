"""
GhostRoute — Detection Index Builder
"""

from __future__ import annotations

from typing import Dict, List, Set, Any
from .models import DetectionBundle, CanonicalRule


class DetectionIndexBuilder:
    """
    Builds lookup indexes for O(1) searches.
    """

    def __init__(self):
        self.technique_index: Dict[str, Set[str]] = {}
        self.platform_index: Dict[str, Set[str]] = {}
        self.provider_index: Dict[str, Set[str]] = {}
        self.author_index: Dict[str, Set[str]] = {}
        self.severity_index: Dict[str, Set[str]] = {}
        self.tag_index: Dict[str, Set[str]] = {}
        self.telemetry_index: Dict[str, Set[str]] = {}

    def rebuild_indexes(self, bundle: DetectionBundle):
        """
        Rebuilds all index mapping references.
        """
        self.technique_index.clear()
        self.platform_index.clear()
        self.provider_index.clear()
        self.author_index.clear()
        self.severity_index.clear()
        self.tag_index.clear()
        self.telemetry_index.clear()

        for rule in bundle.rules.values():
            for tech in rule.mitre_techniques:
                self._add_to_index(self.technique_index, tech, rule.id)
            for plat in rule.platforms:
                self._add_to_index(self.platform_index, plat, rule.id)
            self._add_to_index(self.provider_index, rule.provider, rule.id)
            if rule.author:
                self._add_to_index(self.author_index, rule.author, rule.id)
            self._add_to_index(self.severity_index, rule.severity, rule.id)
            for tag in rule.tags:
                self._add_to_index(self.tag_index, tag, rule.id)
            for source in rule.log_sources:
                self._add_to_index(self.telemetry_index, source, rule.id)

    def _add_to_index(self, index: Dict[str, Set[str]], key: str, rule_id: str):
        k_clean = key.strip().lower()
        if k_clean not in index:
            index[k_clean] = set()
        index[k_clean].add(rule_id)
