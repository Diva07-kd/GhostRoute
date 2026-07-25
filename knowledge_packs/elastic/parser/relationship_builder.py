"""
GhostRoute — Elastic Rule Relationship Engine
===============================================
Indexes and queries bidirectional relationships linking Elastic rules to
MITRE ATT&CK, Windows Event IDs, LOLBAS binaries, OSSEM fields, and Sigma rules.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set

from knowledge_packs.elastic.models import ElasticRule
from knowledge_packs.elastic.parser.rule_dictionary import RuleDictionary


class ElasticRelationshipBuilder:
    """
    Bidirectional relationship manager for Elastic rules.
    """

    def __init__(self, dictionary: RuleDictionary) -> None:
        self.dictionary = dictionary

        # Bidirectional mapping indexes
        self._rule_to_techniques: Dict[str, Set[str]] = {}
        self._technique_to_rules: Dict[str, Set[str]] = {}

        self._rule_to_events: Dict[str, Set[str]] = {}
        self._event_to_rules: Dict[str, Set[str]] = {}

        self._rule_to_lolbas: Dict[str, Set[str]] = {}
        self._lolbas_to_rules: Dict[str, Set[str]] = {}

        self._rule_to_ossem: Dict[str, Set[str]] = {}
        self._ossem_to_rules: Dict[str, Set[str]] = {}

        self._rule_to_sigma: Dict[str, Set[str]] = {}
        self._sigma_to_rules: Dict[str, Set[str]] = {}

        self._build_indexes()

    def _build_indexes(self) -> None:
        for rule in self.dictionary.list_all_rules():
            rid = rule.id.lower()

            # 1. ATT&CK Techniques
            techs = {t.upper() for t in rule.attack_techniques}
            self._rule_to_techniques[rid] = techs
            for t in techs:
                self._technique_to_rules.setdefault(t, set()).add(rid)

            # 2. Windows Event IDs (extracted from query string matching event.code/event.id)
            events = self._extract_event_ids_from_query(rule.query.query)
            self._rule_to_events[rid] = events
            for e in events:
                self._event_to_rules.setdefault(e, set()).add(rid)

            # 3. LOLBAS Binaries (extracted from query)
            lolbins = self._extract_lolbas_binaries(rule.query.query)
            self._rule_to_lolbas[rid] = lolbins
            for b in lolbins:
                self._lolbas_to_rules.setdefault(b, set()).add(rid)

            # 4. OSSEM Fields (extracted from query)
            ossem_fields = self._extract_ossem_fields(rule.query.query)
            self._rule_to_ossem[rid] = ossem_fields
            for f in ossem_fields:
                self._ossem_to_rules.setdefault(f, set()).add(rid)

    def _extract_event_ids_from_query(self, query: str) -> Set[str]:
        event_ids = set()
        # Find matches like event.code : "4688" or event.code == 4688
        matches = re.findall(r"event\.(?:code|id)\s*(?::|==)\s*[\"']?(\d+)[\"']?", query, re.IGNORECASE)
        event_ids.update(matches)
        return event_ids

    def _extract_lolbas_binaries(self, query: str) -> Set[str]:
        known_lolbins = {"certutil.exe", "mshta.exe", "rundll32.exe", "pubprn.vbs", "setupapi.dll"}
        binaries = set()
        q_lower = query.lower()
        for lolbin in known_lolbins:
            if lolbin in q_lower:
                binaries.add(lolbin)
        return binaries

    def _extract_ossem_fields(self, query: str) -> Set[str]:
        # Simple regex looking for words resembling OSSEM schemas e.g. process.name, process.args
        ossem_candidates = re.findall(r"\b([a-z_]+\.[a-z_]+)\b", query)
        # Standardize known mapping equivalents
        ossem_maps = {
            "process.name": "process.name",
            "process.executable": "process.path",
            "process.args": "process.command_line",
            "parent.executable": "process.parent_path",
            "user.name": "user.name",
            "source.ip": "network.source_ip",
            "destination.port": "network.dest_port",
        }
        ossem_fields = set()
        for cand in ossem_candidates:
            if cand in ossem_maps:
                ossem_fields.add(ossem_maps[cand])
        return ossem_fields

    def correlate_with_sigma(self, sigma_pack: Any) -> None:
        """Query Sigma pack to cross-reference shared ATT&CK technique IDs."""
        if not sigma_pack:
            return

        for rule in self.dictionary.list_all_rules():
            rid = rule.id.lower()
            matching_sigmas = set()

            for tech_id in rule.attack_techniques:
                try:
                    # Find Sigma rules mapping to same technique ID
                    sigma_rules = sigma_pack.query_service.find_by_attack(tech_id)
                    for sr in sigma_rules:
                        matching_sigmas.add(sr.id.lower())
                except Exception:
                    continue

            self._rule_to_sigma[rid] = matching_sigmas
            for sid in matching_sigmas:
                self._sigma_to_rules.setdefault(sid, set()).add(rid)

    def get_techniques(self, rule_id: str) -> List[str]:
        return sorted(list(self._rule_to_techniques.get(rule_id.lower(), set())))

    def get_rules_for_technique(self, technique_id: str) -> List[str]:
        return sorted(list(self._technique_to_rules.get(technique_id.upper(), set())))

    def get_events(self, rule_id: str) -> List[str]:
        return sorted(list(self._rule_to_events.get(rule_id.lower(), set())))

    def get_rules_for_event(self, event_id: str) -> List[str]:
        return sorted(list(self._event_to_rules.get(event_id, set())))

    def get_lolbas_binaries(self, rule_id: str) -> List[str]:
        return sorted(list(self._rule_to_lolbas.get(rule_id.lower(), set())))

    def get_rules_for_lolbas(self, binary_name: str) -> List[str]:
        return sorted(list(self._lolbas_to_rules.get(binary_name.lower(), set())))

    def get_ossem_fields(self, rule_id: str) -> List[str]:
        return sorted(list(self._rule_to_ossem.get(rule_id.lower(), set())))

    def get_rules_for_ossem_field(self, ossem_field: str) -> List[str]:
        return sorted(list(self._ossem_to_rules.get(ossem_field.lower(), set())))

    def get_sigmas(self, rule_id: str) -> List[str]:
        return sorted(list(self._rule_to_sigma.get(rule_id.lower(), set())))

    def get_rules_for_sigma(self, sigma_id: str) -> List[str]:
        return sorted(list(self._sigma_to_rules.get(sigma_id.lower(), set())))
