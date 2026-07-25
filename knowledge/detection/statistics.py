"""
GhostRoute — Rule Statistics Compiler
"""

from __future__ import annotations

from typing import Dict, Any
from .models import DetectionBundle


class DetectionStatistics:
    """
    Summarizes simple counter metrics from compiled DetectionBundle.
    """

    def generate_stats(self, bundle: DetectionBundle) -> Dict[str, Any]:
        stats = {
            "total_rules": len(bundle.rules),
            "severity_counts": {},
            "provider_counts": {},
            "status_counts": {}
        }

        for rule in bundle.rules.values():
            sev = rule.severity.lower()
            stats["severity_counts"][sev] = stats["severity_counts"].get(sev, 0) + 1
            prov = rule.provider
            stats["provider_counts"][prov] = stats["provider_counts"].get(prov, 0) + 1
            stat = rule.status.lower()
            stats["status_counts"][stat] = stats["status_counts"].get(stat, 0) + 1

        return stats
