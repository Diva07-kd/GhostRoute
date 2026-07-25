"""
GhostRoute — Detection Rule Query Service targeting SQLite
"""

from __future__ import annotations

from typing import List, Optional, Any
from .object_registry import DetectionObjectRegistry
from .index_builder import DetectionIndexBuilder
from .models import CanonicalRule


class DetectionQueryService:
    """
    Exposes secondary queries for rules by technique, tactic, platform, severity.
    """

    def __init__(self, registry: DetectionObjectRegistry, index_builder: DetectionIndexBuilder):
        self.registry = registry
        self.index_builder = index_builder

    def get_rule(self, rule_id: str) -> Optional[CanonicalRule]:
        return self.registry.get_by_id(rule_id)

    def get_rules_by_technique(self, technique_id: str) -> List[CanonicalRule]:
        with self.registry._get_conn() as conn:
            rows = conn.execute("""
                SELECT r.* FROM rules r 
                JOIN rule_techniques t ON r.id = t.rule_id 
                WHERE t.technique = ?
            """, (technique_id.upper().strip(),)).fetchall()
            return [self.registry._row_to_rule(row) for row in rows]

    def get_rules_by_platform(self, platform: str) -> List[CanonicalRule]:
        return self.registry.get_by_platform(platform)

    def get_rules_by_provider(self, provider: str) -> List[CanonicalRule]:
        return self.registry.get_by_provider(provider)

    def get_rules_by_severity(self, severity: str) -> List[CanonicalRule]:
        return self.registry.get_by_severity(severity)

    def get_rules_by_telemetry(self, telemetry: str) -> List[CanonicalRule]:
        return self.registry.get_by_telemetry(telemetry)
