"""
GhostRoute — SigmaHQ Statistics Aggregator
============================================
Compiles levels distribution, logsource product/service distributions,
and coverage percentages across ATT&CK, Windows Events, LOLBAS, and OSSEM.
"""

from __future__ import annotations

from typing import Any, Dict
from knowledge_packs.sigmahq.parser.rule_dictionary import RuleDictionary


class SigmaStatistics:
    """
    Compiles metrics and mapping coverage baselines for Sigma rules.
    """

    def __init__(self, dictionary: RuleDictionary) -> None:
        self.dictionary = dictionary

    def get_statistics(self, relationships: Any = None) -> Dict[str, Any]:
        """Aggregate stats across all registered rules."""
        rules = self.dictionary.list_all_rules()

        level_dist: Dict[str, int] = {}
        status_dist: Dict[str, int] = {}
        tag_dist: Dict[str, int] = {}

        attack_techs = set()
        attack_tactics = set()

        events_mapped = set()
        lolbas_mapped = set()
        ossem_fields_mapped = set()

        for rule in rules:
            # 1. Level & Status
            level_dist[rule.level] = level_dist.get(rule.level, 0) + 1
            status_dist[rule.status] = status_dist.get(rule.status, 0) + 1

            # 2. Tags
            for tag in rule.tags:
                tag_dist[tag] = tag_dist.get(tag, 0) + 1

            # 3. ATT&CK Techniques & Tactics
            attack_techs.update(rule.attack_techniques)
            attack_tactics.update(rule.attack_tactics)

            # 4. Extract relationships if relationship engine is passed
            if relationships:
                rid = rule.id
                events_mapped.update(relationships.get_events(rid))
                lolbas_mapped.update(relationships.get_lolbas_binaries(rid))
                ossem_fields_mapped.update(relationships.get_ossem_fields(rid))

        return {
            "total_rules": len(rules),
            "level_distribution": level_dist,
            "status_distribution": status_dist,
            "tag_distribution": tag_dist,
            "mapped_attack_techniques_count": len(attack_techs),
            "mapped_attack_techniques": sorted(list(attack_techs)),
            "mapped_attack_tactics_count": len(attack_tactics),
            "mapped_attack_tactics": sorted(list(attack_tactics)),
            "mapped_windows_events_count": len(events_mapped),
            "mapped_windows_events": sorted(list(events_mapped)),
            "mapped_lolbas_binaries_count": len(lolbas_mapped),
            "mapped_lolbas_binaries": sorted(list(lolbas_mapped)),
            "mapped_ossem_fields_count": len(ossem_fields_mapped),
            "mapped_ossem_fields": sorted(list(ossem_fields_mapped)),
            "attack_coverage_rate_pct": round((len(attack_techs) / 42.0) * 100, 2) if attack_techs else 0.0,
        }
