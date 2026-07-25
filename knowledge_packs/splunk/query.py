"""
GhostRoute — Splunk Rule Query Service
=========================================
Exposes search, autocomplete, and cross-pack lookup filters for Splunk rules.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from knowledge_packs.splunk.models import SplunkRule, SplunkStory
from knowledge_packs.splunk.parser.relationship_builder import SplunkRelationshipBuilder
from knowledge_packs.splunk.parser.rule_dictionary import RuleDictionary
from knowledge_packs.splunk.parser.story_dictionary import StoryDictionary


class SplunkQueryService:
    """
    Search and query API service for the Splunk Knowledge Pack.
    """

    def __init__(
        self,
        rule_dict: RuleDictionary,
        story_dict: StoryDictionary,
        relationships: SplunkRelationshipBuilder,
    ) -> None:
        self.rule_dict = rule_dict
        self.story_dict = story_dict
        self.relationships = relationships

    def get_rule(self, rule_id: str) -> Optional[SplunkRule]:
        return self.rule_dict.get_rule(rule_id)

    def get_story(self, name: str) -> Optional[SplunkStory]:
        return self.story_dict.get_story(name)

    def search(self, query: str) -> List[SplunkRule]:
        """Search rules by name, description, query text, or tag."""
        results = []
        q = query.lower()
        for rule in self.rule_dict.list_all_rules():
            if (
                q in rule.name.lower()
                or q in rule.description.lower()
                or q in rule.search.query.lower()
                or any(q in tag.lower() for tag in rule.tags)
            ):
                results.append(rule)
        return sorted(results, key=lambda r: r.name)

    def autocomplete(self, prefix: str) -> List[Dict[str, str]]:
        """Return autocomplete suggestions for quick UI search dropdowns."""
        suggestions = []
        q = prefix.lower()
        
        # Check rules
        for rule in self.rule_dict.list_all_rules():
            if rule.name.lower().startswith(q) or rule.id.lower().startswith(q):
                suggestions.append({
                    "id": rule.id,
                    "name": f"Splunk Rule: {rule.name[:50]}...",
                    "type": "rule",
                })
            if len(suggestions) >= 8:
                break

        # Check stories
        for story in self.story_dict.list_all_stories():
            if story.name.lower().startswith(q):
                suggestions.append({
                    "id": story.name,
                    "name": f"Splunk Story: {story.name[:50]}...",
                    "type": "story",
                })
            if len(suggestions) >= 12:
                break
                
        return suggestions

    def find_by_attack(self, technique_id: str) -> List[SplunkRule]:
        rids = self.relationships.get_rules_for_technique(technique_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_tactic(self, tactic_name: str) -> List[SplunkRule]:
        results = []
        q = tactic_name.lower()
        for rule in self.rule_dict.list_all_rules():
            if any(q == t.lower() for t in rule.attack_tactics):
                results.append(rule)
        return results

    def find_by_subtechnique(self, subtechnique_id: str) -> List[SplunkRule]:
        return self.find_by_attack(subtechnique_id)

    def find_by_story(self, story_name: str) -> List[SplunkRule]:
        results = []
        q = story_name.lower()
        for rule in self.rule_dict.list_all_rules():
            if any(q == story.lower() for story in rule.stories):
                results.append(rule)
        return results

    def find_by_sigma(self, sigma_id: str) -> List[SplunkRule]:
        rids = self.relationships.get_rules_for_sigma(sigma_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_elastic(self, elastic_id: str) -> List[SplunkRule]:
        rids = self.relationships.get_rules_for_elastic(elastic_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_event(self, event_id: str) -> List[SplunkRule]:
        rids = self.relationships.get_rules_for_event(event_id)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_ossem(self, ossem_field: str) -> List[SplunkRule]:
        rids = self.relationships.get_rules_for_ossem_field(ossem_field)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_lolbas(self, binary_name: str) -> List[SplunkRule]:
        rids = self.relationships.get_rules_for_lolbas(binary_name)
        return [self.get_rule(rid) for rid in rids if self.get_rule(rid) is not None]

    def find_by_severity(self, severity: str) -> List[SplunkRule]:
        results = []
        q = severity.lower()
        for rule in self.rule_dict.list_all_rules():
            if q == rule.severity.lower():
                results.append(rule)
        return results

    def find_by_risk(self, min_risk: int) -> List[SplunkRule]:
        results = []
        for rule in self.rule_dict.list_all_rules():
            if rule.risk.risk_score >= min_risk:
                results.append(rule)
        return results

    def find_by_tag(self, tag_name: str) -> List[SplunkRule]:
        results = []
        q = tag_name.lower()
        for rule in self.rule_dict.list_all_rules():
            if any(q == tag.lower() for tag in rule.tags):
                results.append(rule)
        return results
