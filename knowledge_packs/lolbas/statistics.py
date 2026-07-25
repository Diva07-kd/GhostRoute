"""
GhostRoute — LOLBAS Statistics Aggregator
===========================================
Compiles counts, capabilities distributions, and coverage percentages
for OSSEM, Windows Events, and MITRE ATT&CK.
"""

from __future__ import annotations

from typing import Any, Dict
from knowledge_packs.lolbas.parser.binary_dictionary import BinaryDictionary


class LolbasStatistics:
    """
    Compiles metrics and distributions across the LOLBAS catalog.
    """

    def __init__(self, dictionary: BinaryDictionary) -> None:
        self.dictionary = dictionary

    def get_statistics(self) -> Dict[str, Any]:
        """Aggregate stats across all registered LOLBAS entries."""
        entries = self.dictionary.list_all_entries()

        cap_dist: Dict[str, int] = {}
        cat_dist: Dict[str, int] = {}

        attack_techs = set()
        attack_tactics = set()
        ossem_fields = set()
        windows_events = set()

        for entry in entries:
            # 1. Capabilities
            for cap in entry.capabilities:
                c_low = cap.lower()
                cap_dist[c_low] = cap_dist.get(c_low, 0) + 1

            # 2. Categories
            for cat in entry.categories:
                cat_low = cat.lower()
                cat_dist[cat_low] = cat_dist.get(cat_low, 0) + 1

            # 3. ATT&CK Linkage
            attack_techs.update(entry.attack.techniques)
            attack_tactics.update(entry.attack.tactics)

            # 4. OSSEM Normalization
            ossem_fields.update(entry.ossem.mapped_fields.values())

            # 5. Windows Event Log mapping
            for mapping in entry.windows_events:
                windows_events.update(mapping.event_ids)

        return {
            "total_lolbins": len(entries),
            "capability_distribution": cap_dist,
            "category_distribution": cat_dist,
            "mapped_attack_techniques_count": len(attack_techs),
            "mapped_attack_techniques": sorted(list(attack_techs)),
            "mapped_attack_tactics_count": len(attack_tactics),
            "mapped_attack_tactics": sorted(list(attack_tactics)),
            "mapped_ossem_fields_count": len(ossem_fields),
            "mapped_ossem_fields": sorted(list(ossem_fields)),
            "mapped_windows_events_count": len(windows_events),
            "mapped_windows_events": sorted(list(windows_events)),
            "overall_attack_coverage_pct": round((len(attack_techs) / 42.0) * 100, 2) if attack_techs else 0.0,
        }
