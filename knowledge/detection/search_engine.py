"""
GhostRoute — Rule Search Engine
"""

from __future__ import annotations

import re
from typing import List, Any, Optional
from .object_registry import DetectionObjectRegistry
from .index_builder import DetectionIndexBuilder
from .models import CanonicalRule


class DetectionSearchEngine:
    """
    Executes search queries across rules by rule ID, tactic, technique, severity, keyword or regex.
    """

    def __init__(self, registry: DetectionObjectRegistry, index_builder: DetectionIndexBuilder):
        self.registry = registry
        self.index_builder = index_builder

    def search(self, query_string: str) -> List[CanonicalRule]:
        """
        Executes a case-insensitive keyword search across rule fields.
        """
        q_clean = query_string.strip().lower()
        if not q_clean:
            return []
            
        results = []
        for rule in self.registry.get_all_rules():
            if (
                q_clean in rule.id.lower() or
                q_clean in rule.title.lower() or
                q_clean in rule.description.lower() or
                (rule.author and q_clean in rule.author.lower()) or
                q_clean in rule.provider.lower() or
                q_clean in rule.detection_logic.lower() or
                any(q_clean in t.lower() for t in rule.tags) or
                any(q_clean in tech.lower() for tech in rule.mitre_techniques)
            ):
                results.append(rule)
        return results

    def search_by_regex(self, regex_pattern: str) -> List[CanonicalRule]:
        """
        Compiles and runs a regex search across rule logic and description.
        """
        try:
            rx = re.compile(regex_pattern, re.IGNORECASE)
        except re.error:
            return []

        results = []
        for rule in self.registry.get_all_rules():
            if rx.search(rule.title) or rx.search(rule.description) or rx.search(rule.detection_logic):
                results.append(rule)
        return results

    def search_by_mitre_id(self, mitre_id: str) -> List[CanonicalRule]:
        rule_ids = self.index_builder.technique_index.get(mitre_id.strip().lower(), set())
        return [self.registry.get_by_id(rid) for rid in rule_ids if self.registry.get_by_id(rid)]

    def search_by_platform(self, platform: str) -> List[CanonicalRule]:
        rule_ids = self.index_builder.platform_index.get(platform.strip().lower(), set())
        return [self.registry.get_by_id(rid) for rid in rule_ids if self.registry.get_by_id(rid)]

    def search_by_telemetry(self, telemetry: str) -> List[CanonicalRule]:
        rule_ids = self.index_builder.telemetry_index.get(telemetry.strip().lower(), set())
        return [self.registry.get_by_id(rid) for rid in rule_ids if self.registry.get_by_id(rid)]
