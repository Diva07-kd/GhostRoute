"""
GhostRoute — MITRE ATT&CK Statistics Compiler
"""

from __future__ import annotations

from typing import Dict, Any
from .models import AttackBundle


class ATTACKStatistics:
    """
    Computes count summaries and platform coverage stats.
    """

    def generate_stats(self, bundle: AttackBundle) -> Dict[str, Any]:
        """
        Gathers count metrics across Tactics, Techniques, Mitigations, and Software.
        """
        # Calculate platform counts
        platform_counts: Dict[str, int] = {}
        for tech in bundle.techniques.values():
            for plat in tech.platforms:
                plat_lower = plat.lower()
                platform_counts[plat_lower] = platform_counts.get(plat_lower, 0) + 1

        subtech_count = sum(1 for t in bundle.techniques.values() if t.parent_id is not None)
        base_tech_count = len(bundle.techniques) - subtech_count

        return {
            "tactics_count": len(bundle.tactics),
            "techniques_count": len(bundle.techniques),
            "base_techniques_count": base_tech_count,
            "subtechniques_count": subtech_count,
            "mitigations_count": len(bundle.mitigations),
            "groups_count": len(bundle.groups),
            "malware_count": len(bundle.malware),
            "tools_count": len(bundle.tools),
            "campaigns_count": len(bundle.campaigns),
            "data_sources_count": len(bundle.data_sources),
            "data_components_count": len(bundle.data_components),
            "relationships_count": len(bundle.relationships),
            "platform_distribution": platform_counts
        }
