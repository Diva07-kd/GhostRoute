"""
GhostRoute — Splunk Content Statistics Aggregator
===================================================
Compiles metrics, risk distributions, Analytic Stories ratios, and coverage metrics.
"""

from __future__ import annotations

from typing import Any, Dict
from knowledge_packs.splunk.parser.rule_dictionary import RuleDictionary
from knowledge_packs.splunk.parser.story_dictionary import StoryDictionary


class SplunkStatistics:
    """
    Compiles metrics and distributions across Splunk rules and stories.
    """

    def __init__(self, rule_dict: RuleDictionary, story_dict: StoryDictionary) -> None:
        self.rule_dict = rule_dict
        self.story_dict = story_dict

    def get_statistics(self, relationships: Any = None) -> Dict[str, Any]:
        """Aggregate stats across all registered rules."""
        rules = self.rule_dict.list_all_rules()
        stories = self.story_dict.list_all_stories()

        sev_dist: Dict[str, int] = {}
        risk_dist: Dict[str, int] = {}
        story_dist: Dict[str, int] = {}
        tactic_dist: Dict[str, int] = {}

        attack_techs = set()
        events_mapped = set()
        lolbas_mapped = set()
        ossem_fields_mapped = set()
        sigma_mapped = set()
        elastic_mapped = set()

        for rule in rules:
            # 1. Severity & Risk
            sev_dist[rule.severity] = sev_dist.get(rule.severity, 0) + 1
            risk_dist[rule.risk.risk_score] = risk_dist.get(rule.risk.risk_score, 0) + 1

            # 2. Analytic Stories
            for story in rule.stories:
                story_dist[story] = story_dist.get(story, 0) + 1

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

        return {
            "total_rules": len(rules),
            "total_stories": len(stories),
            "rules_per_story": story_dist,
            "rules_per_severity": sev_dist,
            "rules_per_risk_score": risk_dist,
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
            "overall_attack_coverage_pct": round((len(attack_techs) / 42.0) * 100, 2) if attack_techs else 0.0,
        }
