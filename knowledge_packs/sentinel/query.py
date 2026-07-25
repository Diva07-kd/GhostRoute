"""
GhostRoute — Microsoft Sentinel Rule Query Service
=====================================================
Exposes search, autocomplete, and cross-pack lookup filters for Sentinel rules.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from knowledge_packs.sentinel.models import SentinelRule
from knowledge_packs.sentinel.parser.entity_dictionary import EntityDictionary
from knowledge_packs.sentinel.parser.relationship_builder import SentinelRelationshipBuilder
from knowledge_packs.sentinel.parser.rule_dictionary import RuleDictionary


class SentinelQueryService:
    """
    Search and query API service for the Microsoft Sentinel Knowledge Pack.
    """

    def __init__(
        self,
        rule_dict: RuleDictionary,
        entity_dict: EntityDictionary,
        relationships: SentinelRelationshipBuilder,
    ) -> None:
        self.rule_dict = rule_dict
        self.entity_dict = entity_dict
        self.relationships = relationships

    def get_rule(self, rule_id: str) -> Optional[SentinelRule]:
        return self.rule_dict.get_rule(rule_id)

    def search(self, query: str) -> List[SentinelRule]:
        """Search rules by name, description, query text, or tag."""
        results = []
        q = query.lower()
        for rule in self.rule_dict.list_all_rules():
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
        for rule in self.rule_dict.list_all_rules():
            if rule.name.lower().startswith(q) or rule.id.lower().startswith(q):
                suggestions.append({
                    "id": rule.id,
                    "name": f"Sentinel: {rule.name[:50]}...",
                    "type": "rule",
                })
            if len(suggestions) >= 10:
                break
        return suggestions

    def find_by_attack(self, technique_id: str) -> List[SentinelRule]:
        rids = self.relationships.get_rules_for_technique(technique_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_tactic(self, tactic_name: str) -> List[SentinelRule]:
        results = []
        q = tactic_name.lower()
        for rule in self.rule_dict.list_all_rules():
            if any(q == t.lower() for t in rule.attack_tactics):
                results.append(rule)
        return results

    def find_by_subtechnique(self, subtechnique_id: str) -> List[SentinelRule]:
        return self.find_by_attack(subtechnique_id)

    def find_by_entity(self, entity_type: str) -> List[SentinelRule]:
        results = []
        q = entity_type.lower()
        for rule in self.rule_dict.list_all_rules():
            if any(q == mapping.entity_type.lower() for mapping in rule.entity_mappings):
                results.append(rule)
        return results

    def find_by_sigma(self, sigma_id: str) -> List[SentinelRule]:
        rids = self.relationships.get_rules_for_sigma(sigma_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_elastic(self, elastic_id: str) -> List[SentinelRule]:
        rids = self.relationships.get_rules_for_elastic(elastic_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_splunk(self, splunk_id: str) -> List[SentinelRule]:
        rids = self.relationships.get_rules_for_splunk(splunk_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_event(self, event_id: str) -> List[SentinelRule]:
        rids = self.relationships.get_rules_for_event(event_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_ossem(self, ossem_field: str) -> List[SentinelRule]:
        rids = self.relationships.get_rules_for_ossem_field(ossem_field)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_lolbas(self, binary_name: str) -> List[SentinelRule]:
        rids = self.relationships.get_rules_for_lolbas(binary_name)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_severity(self, severity: str) -> List[SentinelRule]:
        results = []
        q = severity.lower()
        for rule in self.rule_dict.list_all_rules():
            if q == rule.severity.lower():
                results.append(rule)
        return results

    def find_by_tag(self, tag_name: str) -> List[SentinelRule]:
        results = []
        q = tag_name.lower()
        for rule in self.rule_dict.list_all_rules():
            if any(q == tag.lower() for tag in rule.tags):
                results.append(rule)
        return results
