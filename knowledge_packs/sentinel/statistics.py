"""
GhostRoute — Microsoft Sentinel Content Statistics Aggregator
===============================================================
Compiles metrics, risk distributions, entity mappings, and coverage metrics.
"""

from __future__ import annotations

from typing import Any, Dict
from knowledge_packs.sentinel.parser.rule_dictionary import RuleDictionary


class SentinelStatistics:
    """
    Compiles metrics and distributions across Sentinel rules and entities.
    """

    def __init__(self, rule_dict: RuleDictionary) -> None:
        self.rule_dict = rule_dict

    def get_statistics(self, relationships: Any = None) -> Dict[str, Any]:
        """Aggregate stats across all registered rules."""
        rules = self.rule_dict.list_all_rules()

        sev_dist: Dict[str, int] = {}
        entity_dist: Dict[str, int] = {}
        tactic_dist: Dict[str, int] = {}

        attack_techs = set()
        events_mapped = set()
        lolbas_mapped = set()
        ossem_fields_mapped = set()
        sigma_mapped = set()
        elastic_mapped = set()
        splunk_mapped = set()

        for rule in rules:
            # 1. Severity
            sev_dist[rule.severity] = sev_dist.get(rule.severity, 0) + 1

            # 2. Entity Mappings
            for mapping in rule.entity_mappings:
                etype = mapping.entity_type
                entity_dist[etype] = entity_dist.get(etype, 0) + 1

            # 3. ATT&CK techniques & tactics
            attack_techs.update(rule.attack_techniques)
            for tactic in rule.attack_tactics:
                tactic_dist[tactic] = tactic_dist.get(tactic, 0) + 1

            # 4. Relationships (if passed)
            if relationships:
                rid = rule.id
                events_mapped.update(relationships.get_events(rid))
                lolbas_mapped.update(relationships.get_lolbas_binaries(rid))
                ossem_fields_mapped.update(relationships.get_ossem_fields(rid))
                sigma_mapped.update(relationships.get_sigmas(rid))
                elastic_mapped.update(relationships.get_elastics(rid))
                splunk_mapped.update(relationships.get_splunks(rid))

        return {
            "total_rules": len(rules),
            "rules_per_severity": sev_dist,
            "rules_per_entity": entity_dist,
            "rules_per_attack_tactic": tactic_dist,
            "rules_per_attack_technique_count": len(attack_techs),
            "rules_per_attack_technique": sorted(list(attack_techs)),
            "mapped_windows_events_count": len(events_mapped),
            "mapped_windows_events": sorted(list(events_mapped)),
            "mapped_lolbas_binaries_count": len(lolbas_mapped),
            "mapped_lolbas_binaries": sorted(list(lolbas_mapped)),
            "mapped_ossem_fields_count": len(ossem_fields_mapped),
            "mapped_ossem_fields": sorted(list(ossem_fields_mapped)),
            "mapped_sigma_correlations_count": len(sigma_mapped),
            "mapped_sigma_correlations": sorted(list(sigma_mapped)),
            "mapped_elastic_correlations_count": len(elastic_mapped),
            "mapped_elastic_correlations": sorted(list(elastic_mapped)),
            "mapped_splunk_correlations_count": len(splunk_mapped),
            "mapped_splunk_correlations": sorted(list(splunk_mapped)),
            "overall_attack_coverage_pct": round((len(attack_techs) / 42.0) * 100, 2) if attack_techs else 0.0,
        }
