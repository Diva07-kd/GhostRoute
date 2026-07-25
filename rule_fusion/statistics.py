"""
GhostRoute — Rule Fusion Statistics Aggregator
================================================
Compiles overall metrics, vendor ratios, technique distributions, and confidence profiles.
"""

from __future__ import annotations

from typing import Dict, List, Any
from rule_fusion.models import CanonicalDetection


class FusionStatisticsCalculator:
    """
    Compiles metrics and distributions across the fused rule base.
    """

    def __init__(self, detections: Dict[str, CanonicalDetection]) -> None:
        self.detections = detections

    def get_statistics(self) -> Dict[str, Any]:
        """Aggregate stats across all canonical detections."""
        dets = list(self.detections.values())
        
        vendor_counts: Dict[str, int] = {}
        tech_counts: Dict[str, int] = {}
        tactic_counts: Dict[str, int] = {}
        behavior_counts: Dict[str, int] = {}
        confidence_distribution = {"excellent": 0, "good": 0, "fair": 0, "low": 0}
        
        total_rules_fused = 0
        unmatched_rules_count = 0

        for d in dets:
            rule_count = len(d.sources)
            total_rules_fused += rule_count
            if rule_count == 1:
                unmatched_rules_count += 1

            # Behavior categories
            behavior_counts[d.behavior_category] = behavior_counts.get(d.behavior_category, 0) + 1

            # Vendor coverage
            for src in d.sources:
                vendor_counts[src.vendor] = vendor_counts.get(src.vendor, 0) + 1

            # Techniques & Tactics
            for tech in d.attack_techniques:
                tech_counts[tech] = tech_counts.get(tech, 0) + 1
            for tac in d.attack_tactics:
                tactic_counts[tac] = tactic_counts.get(tac, 0) + 1

            # Confidence scores
            score = d.confidence.overall_score
            if score >= 80.0:
                confidence_distribution["excellent"] += 1
            elif score >= 60.0:
                confidence_distribution["good"] += 1
            elif score >= 40.0:
                confidence_distribution["fair"] += 1
            else:
                confidence_distribution["low"] += 1

        avg_rules_per_det = round(total_rules_fused / len(dets), 2) if dets else 0.0
        success_rate = round(((total_rules_fused - unmatched_rules_count) / total_rules_fused) * 100, 2) if total_rules_fused else 0.0

        return {
            "total_canonical_detections": len(dets),
            "total_fused_rules": total_rules_fused,
            "average_rules_per_detection": avg_rules_per_det,
            "unmatched_rules": unmatched_rules_count,
            "fusion_success_rate_pct": success_rate,
            "vendor_coverage": vendor_counts,
            "technique_coverage": tech_counts,
            "tactic_coverage": tactic_counts,
            "behavior_categories": behavior_counts,
            "confidence_distribution": confidence_distribution,
        }
