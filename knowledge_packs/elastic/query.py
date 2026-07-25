"""
GhostRoute — Elastic Rule Query Service
==========================================
Exposes search, autocomplete, and cross-pack lookup filters for Elastic rules.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from knowledge_packs.elastic.models import ElasticRule
from knowledge_packs.elastic.parser.relationship_builder import ElasticRelationshipBuilder
from knowledge_packs.elastic.parser.rule_dictionary import RuleDictionary


class ElasticQueryService:
    """
    Search and query API service for the Elastic Knowledge Pack.
    """

    def __init__(self, dictionary: RuleDictionary, relationships: ElasticRelationshipBuilder) -> None:
        self.dictionary = dictionary
        self.relationships = relationships

    def get_rule(self, rule_id: str) -> Optional[ElasticRule]:
        return self.dictionary.get_rule(rule_id)

    def search(self, query: str) -> List[ElasticRule]:
        """Search rules by name, description, query text, or tag."""
        results = []
        q = query.lower()
        for rule in self.dictionary.list_all_rules():
            if (
                q in rule.name.lower()
                or q in rule.description.lower()
                or q in rule.query.query.lower()
                or any(q in tag.lower() for tag in rule.tags)
            ):
                results.append(rule)
        return sorted(results, key=lambda r: r.name)

    def autocomplete(self, prefix: str) -> List[Dict[str, str]]:
        """Return autocomplete suggestions for quick UI search dropdowns."""
        suggestions = []
        q = prefix.lower()
        for rule in self.dictionary.list_all_rules():
            if rule.name.lower().startswith(q) or rule.id.lower().startswith(q):
                suggestions.append({
                    "id": rule.id,
                    "name": f"Elastic: {rule.name[:50]}...",
                    "type": "rule",
                })
            if len(suggestions) >= 10:
                break
        return suggestions

    def find_by_attack(self, technique_id: str) -> List[ElasticRule]:
        rids = self.relationships.get_rules_for_technique(technique_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_tactic(self, tactic_name: str) -> List[ElasticRule]:
        results = []
        q = tactic_name.lower()
        for rule in self.dictionary.list_all_rules():
            if any(q == t.lower() for t in rule.attack_tactics):
                results.append(rule)
        return results

    def find_by_subtechnique(self, subtechnique_id: str) -> List[ElasticRule]:
        return self.find_by_attack(subtechnique_id)

    def find_by_datasource(self, datasource_name: str) -> List[ElasticRule]:
        # Approximate mapping check on logsources or tags
        results = []
        q = datasource_name.lower()
        for rule in self.dictionary.list_all_rules():
            for threat in rule.threats:
                for tech in threat.techniques:
                    # If matches or framework ds matches
                    if q in tech.name.lower():
                        results.append(rule)
        return list(set(results))

    def find_by_event(self, event_id: str) -> List[ElasticRule]:
        rids = self.relationships.get_rules_for_event(event_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_provider(self, provider_name: str) -> List[ElasticRule]:
        # Approximate matching based on index pattern or tags
        results = []
        q = provider_name.lower()
        for rule in self.dictionary.list_all_rules():
            if any(q in pattern.lower() for pattern in rule.index_patterns) or any(q in tag.lower() for tag in rule.tags):
                results.append(rule)
        return results

    def find_by_ossem_field(self, ossem_field: str) -> List[ElasticRule]:
        rids = self.relationships.get_rules_for_ossem_field(ossem_field)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_lolbas(self, binary_name: str) -> List[ElasticRule]:
        rids = self.relationships.get_rules_for_lolbas(binary_name)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_sigma(self, sigma_id: str) -> List[ElasticRule]:
        rids = self.relationships.get_rules_for_sigma(sigma_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_language(self, language: str) -> List[ElasticRule]:
        results = []
        q = language.lower()
        for rule in self.dictionary.list_all_rules():
            if q == rule.query.language.lower():
                results.append(rule)
        return results

    def find_by_risk(self, min_risk: int) -> List[ElasticRule]:
        results = []
        for rule in self.dictionary.list_all_rules():
            if rule.risk_score >= min_risk:
                results.append(rule)
        return results

    def find_by_severity(self, severity: str) -> List[ElasticRule]:
        results = []
        q = severity.lower()
        for rule in self.dictionary.list_all_rules():
            if q == rule.severity.lower():
                results.append(rule)
        return results

    def find_by_index(self, index_pattern: str) -> List[ElasticRule]:
        results = []
        q = index_pattern.lower()
        for rule in self.dictionary.list_all_rules():
            if any(q in pattern.lower() for pattern in rule.index_patterns):
                results.append(rule)
        return results

    def find_by_tag(self, tag_name: str) -> List[ElasticRule]:
        results = []
        q = tag_name.lower()
        for rule in self.dictionary.list_all_rules():
            if any(q == tag.lower() for tag in rule.tags):
                results.append(rule)
        return results
