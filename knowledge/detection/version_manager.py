"""
GhostRoute — Detection Version Manager
"""

from __future__ import annotations

from typing import Dict, List, Optional, Any
from .models import DetectionVersion, CanonicalRule


class DetectionVersionManager:
    """
    Manages metadata versions and tracks additions/deprecations.
    """

    def __init__(self, current_version: DetectionVersion):
        self.current_version = current_version
        self.rules_metadata: Dict[str, Dict[str, Any]] = {}

    def register_metadata(self, rules: List[CanonicalRule]):
        for r in rules:
            self.rules_metadata[r.id] = {
                "version": r.version,
                "status": r.status,
                "hash": r.rule_hash
            }

    def get_lifecycle_summary(self) -> Dict[str, int]:
        summary = {"active": 0, "deprecated": 0, "revoked": 0}
        for data in self.rules_metadata.values():
            status = data["status"]
            if status in ["deprecated", "archived"]:
                summary["deprecated"] += 1
            elif status == "revoked":
                summary["revoked"] += 1
            else:
                summary["active"] += 1
        return summary
