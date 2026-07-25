"""
GhostRoute — SigmaHQ Rule Query Service
=========================================
Exposes robust search, filtering, and cross-pack lookup APIs for Sigma rules.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.sigmahq.models import SigmaRule
from knowledge_packs.sigmahq.parser.relationship_builder import SigmaRelationshipBuilder
from knowledge_packs.sigmahq.parser.rule_dictionary import RuleDictionary


class SigmaQueryService:
    """
    Search and query API service for the SigmaHQ Knowledge Pack.
    """

    def __init__(self, dictionary: RuleDictionary, relationships: SigmaRelationshipBuilder) -> None:
        self.dictionary = dictionary
        self.relationships = relationships

    def get_rule(self, rule_id: str) -> Optional[SigmaRule]:
        return self.dictionary.get_rule(rule_id)

    def search(self, query: str) -> List[SigmaRule]:
        """Search rules by title, description, level, status, or tag."""
        results = []
        q = query.lower()
        for rule in self.dictionary.list_all_rules():
            if (
                q in rule.title.lower()
                or q in rule.description.lower()
                or q in rule.level.lower()
                or any(q in tag.lower() for tag in rule.tags)
            ):
                results.append(rule)
        return sorted(results, key=lambda r: r.title)

    def autocomplete(self, prefix: str) -> List[Dict[str, str]]:
        """Return autocomplete suggestions for quick UI search dropdowns."""
        suggestions = []
        q = prefix.lower()
        for rule in self.dictionary.list_all_rules():
            if rule.title.lower().startswith(q) or rule.id.lower().startswith(q):
                suggestions.append({
                    "id": rule.id,
                    "name": f"Sigma: {rule.title[:50]}...",
                    "type": "rule",
                })
            if len(suggestions) >= 10:
                break
        return suggestions

    def find_by_attack(self, technique_id: str) -> List[SigmaRule]:
        rids = self.relationships.get_rules_for_technique(technique_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_logsource(
        self,
        category: Optional[str] = None,
        product: Optional[str] = None,
        service: Optional[str] = None,
    ) -> List[SigmaRule]:
        """Find rules matching a logsource descriptor."""
        results = []
        for rule in self.dictionary.list_all_rules():
            ls = rule.logsource
            if category and (not ls.category or category.lower() != ls.category.lower()):
                continue
            if product and (not ls.product or product.lower() != ls.product.lower()):
                continue
            if service and (not ls.service or service.lower() != ls.service.lower()):
                continue
            results.append(rule)
        return results

    def find_by_level(self, level: str) -> List[SigmaRule]:
        results = []
        q = level.lower()
        for rule in self.dictionary.list_all_rules():
            if q == rule.level.lower():
                results.append(rule)
        return results

    def find_by_event(self, event_id: str) -> List[SigmaRule]:
        rids = self.relationships.get_rules_for_event(event_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_lolbas(self, binary_name: str) -> List[SigmaRule]:
        rids = self.relationships.get_rules_for_lolbas(binary_name)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_ossem_field(self, ossem_field: str) -> List[SigmaRule]:
        rids = self.relationships.get_rules_for_ossem_field(ossem_field)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_tag(self, tag_name: str) -> List[SigmaRule]:
        results = []
        q = tag_name.lower()
        for rule in self.dictionary.list_all_rules():
            if any(q == tag.lower() for tag in rule.tags):
                results.append(rule)
        return results
