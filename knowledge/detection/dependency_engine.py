"""
GhostRoute — Rule Telemetry Dependency Engine
"""

from __future__ import annotations

from typing import List, Dict, Any
from .models import CanonicalRule


class RuleDependencyEngine:
    """
    Evaluates telemetry and platform requirements to check if a rule is runnable.
    """

    def check_telemetry_compatibility(self, rule: CanonicalRule, available_telemetry: List[str]) -> Dict[str, Any]:
        """
        Validates if rule log sources match the available customer telemetry.
        """
        available_set = {t.lower().strip() for t in available_telemetry}
        required_sources = [r.lower().strip() for r in rule.required_telemetry]
        
        missing = [req for req in required_sources if req not in available_set]
        is_compatible = len(missing) == 0

        return {
            "rule_id": rule.id,
            "is_compatible": is_compatible,
            "missing_telemetry": missing,
            "coverage_percentage": (1.0 - (len(missing) / max(len(required_sources), 1))) * 100.0
        }

    def check_platform_compatibility(self, rule: CanonicalRule, system_platforms: List[str]) -> bool:
        """
        Checks if the rule is designed for the specified platforms.
        """
        system_set = {p.lower().strip() for p in system_platforms}
        rule_set = {p.lower().strip() for p in rule.platforms}
        return len(rule_set.intersection(system_set)) > 0
