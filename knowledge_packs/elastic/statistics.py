"""
GhostRoute — Elastic Rule Statistics Aggregator
=================================================
Compiles metrics, severity/risk distributions, query language distributions,
and coverage baselines across ATT&CK, Events, LOLBAS, OSSEM, and Sigma.
"""

from __future__ import annotations

from typing import Any, Dict
from knowledge_packs.elastic.parser.rule_dictionary import RuleDictionary


class ElasticStatistics:
    """
    Compiles metrics and distributions across the Elastic rule base.
    """

    def __init__(self, dictionary: RuleDictionary) -> None:
        self.dictionary = dictionary

    def get_statistics(self, relationships: Any = None) -> Dict[str, Any]:
        """Aggregate stats across all registered rules."""
        rules = self.dictionary.list_all_rules()

        sev_dist: Dict[str, int] = {}
        risk_dist: Dict[str, int] = {}
        lang_dist: Dict[str, int] = {}
        tactic_dist: Dict[str, int] = {}
        pattern_dist: Dict[str, int] = {}

        attack_techs = set()
        events_mapped = set()
        lolbas_mapped = set()
        ossem_fields_mapped = set()
        sigma_mapped = set()

        for rule in rules:
            # 1. Severity, Risk, Language
            sev_dist[rule.severity] = sev_dist.get(rule.severity, 0) + 1
            risk_dist[rule.risk_score] = risk_dist.get(rule.risk_score, 0) + 1
            lang_dist[rule.query.language] = lang_dist.get(rule.query.language, 0) + 1

            # 2. Index Patterns
            for pattern in rule.index_patterns:
                pattern_dist[pattern] = pattern_dist.get(pattern, 0) + 1

            # 3. ATT&CK tactics & techniques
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

        return {
            "total_rules": len(rules),
            "rules_per_severity": sev_dist,
            "rules_per_risk_score": risk_dist,
            "rules_per_language": lang_dist,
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
            "rules_per_index_pattern": pattern_dist,
            "overall_attack_coverage_pct": round((len(attack_techs) / 42.0) * 100, 2) if attack_techs else 0.0,
        }
