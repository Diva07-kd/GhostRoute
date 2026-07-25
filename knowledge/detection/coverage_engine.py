"""
GhostRoute — Tactical and Telemetry Coverage Engine
"""

from __future__ import annotations

from typing import List, Dict, Set, Any
from .models import CanonicalRule


class DetectionCoverageEngine:
    """
    Evaluates rule mappings against target platforms and techniques to flag coverage gaps.
    """

    def calculate_coverage(
        self,
        rules: List[CanonicalRule],
        all_tactic_names: List[str],
        all_technique_ids: List[str]
    ) -> Dict[str, Any]:
        """
        Computes metric ratios of rule coverage.
        """
        covered_techniques: Set[str] = set()
        covered_tactics: Set[str] = set()
        platform_distribution: Dict[str, int] = {}
        telemetry_distribution: Dict[str, int] = {}

        for rule in rules:
            for tech in rule.mitre_techniques:
                covered_techniques.add(tech.upper())
            for tactic in rule.mitre_tactics:
                covered_tactics.add(tactic.title())
            for plat in rule.platforms:
                p_clean = plat.lower()
                platform_distribution[p_clean] = platform_distribution.get(p_clean, 0) + 1
            for source in rule.log_sources:
                s_clean = source.lower()
                telemetry_distribution[s_clean] = telemetry_distribution.get(s_clean, 0) + 1

        uncovered_techniques = [t for t in all_technique_ids if t.upper() not in covered_techniques]
        uncovered_tactics = [tac for tac in all_tactic_names if tac.title() not in covered_tactics]

        return {
            "total_techniques_evaluated": len(all_technique_ids),
            "covered_techniques_count": len(covered_techniques),
            "technique_coverage_ratio": len(covered_techniques) / max(len(all_technique_ids), 1),
            "uncovered_techniques": uncovered_techniques,
            "uncovered_tactics": uncovered_tactics,
            "platform_distribution": platform_distribution,
            "telemetry_distribution": telemetry_distribution
        }
