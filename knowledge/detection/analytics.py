"""
GhostRoute — Rule Analytics Engine
"""

from __future__ import annotations

from typing import Dict, Any, List
from .models import DetectionBundle


class DetectionAnalytics:
    """
    Computes platform metrics, rule quality metrics, and telemetry density distributions.
    """

    def calculate_analytics(self, bundle: DetectionBundle) -> Dict[str, Any]:
        total_rules = len(bundle.rules)
        if total_rules == 0:
            return {}

        platform_counts = {}
        telemetry_counts = {}
        techniques_covered = set()
        tactics_covered = set()
        quality_scores = []

        for rule in bundle.rules.values():
            for p in rule.platforms:
                p_clean = p.lower()
                platform_counts[p_clean] = platform_counts.get(p_clean, 0) + 1
            for source in rule.log_sources:
                s_clean = source.lower()
                telemetry_counts[s_clean] = telemetry_counts.get(s_clean, 0) + 1
            for tech in rule.mitre_techniques:
                techniques_covered.add(tech.upper())
            for tactic in rule.mitre_tactics:
                tactics_covered.add(tactic.title())
            quality_scores.append(rule.quality_score)

        avg_quality = sum(quality_scores) / len(quality_scores) if quality_scores else 0.0

        maturity_index = "Low"
        if len(techniques_covered) > 5 and avg_quality > 70.0:
            maturity_index = "Optimized"
        elif len(techniques_covered) > 2 and avg_quality > 50.0:
            maturity_index = "Managed"

        return {
            "platform_distribution": platform_counts,
            "telemetry_distribution": telemetry_counts,
            "techniques_covered_count": len(techniques_covered),
            "tactics_covered_count": len(tactics_covered),
            "average_rule_quality_score": round(avg_quality, 2),
            "detection_maturity_level": maturity_index
        }
