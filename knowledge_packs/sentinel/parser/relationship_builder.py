"""
GhostRoute — Microsoft Sentinel Rule Relationship Engine
==========================================================
Indexes and queries bidirectional relationships linking Microsoft Sentinel rules to
MITRE ATT&CK, Windows Event IDs, LOLBAS binaries, OSSEM fields, Sigma, Elastic, and Splunk rules.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set

from knowledge_packs.sentinel.models import SentinelRule
from knowledge_packs.sentinel.parser.rule_dictionary import RuleDictionary


class SentinelRelationshipBuilder:
    """
    Bidirectional relationship manager for Sentinel rules.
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

        self._rule_to_elastic: Dict[str, Set[str]] = {}
        self._elastic_to_rules: Dict[str, Set[str]] = {}

        self._rule_to_splunk: Dict[str, Set[str]] = {}
        self._splunk_to_rules: Dict[str, Set[str]] = {}

        self._build_indexes()

    def _build_indexes(self) -> None:
        for rule in self.dictionary.list_all_rules():
            rid = rule.id.lower()

            # 1. ATT&CK Techniques
            techs = {t.upper() for t in rule.attack_techniques}
            self._rule_to_techniques[rid] = techs
            for t in techs:
                self._technique_to_rules.setdefault(t, set()).add(rid)

            # 2. Windows Event IDs (extracted from KQL event parsing)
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
        # Find matches like EventID == 4688 or EventID == 1 or EventID == "4688"
        matches = re.findall(r"EventID\s*(?:==|=)\s*[\"']?(\d+)[\"']?", query, re.IGNORECASE)
        event_ids.update(matches)
        return event_ids

    def _extract_lolbas_binaries(self, query: str) -> Set[str]:
        known_lolbins = {"certutil.exe", "mshta.exe", "rundll32.exe", "pubprn.vbs", "setupapi.dll", "certutil", "mshta", "rundll32"}
        binaries = set()
        q_lower = query.lower()
        for lolbin in known_lolbins:
            if lolbin in q_lower:
                # Normalize extension
                norm_name = lolbin if lolbin.endswith(".exe") or lolbin.endswith(".vbs") or lolbin.endswith(".dll") else f"{lolbin}.exe"
                binaries.add(norm_name)
        return binaries

    def _extract_ossem_fields(self, query: str) -> Set[str]:
        # KQL columns matching OSSEM
        ossem_maps = {
            "image": "process.path",
            "commandline": "process.command_line",
            "parentimage": "process.parent_path",
            "account": "user.name",
            "ipaddress": "network.source_ip",
            "port": "network.dest_port",
        }
        ossem_fields = set()
        q_lower = query.lower()
        for field, cdm in ossem_maps.items():
            if field in q_lower:
                ossem_fields.add(cdm)
        return ossem_fields

    def correlate_with_other_packs(self, sigma_pack: Any = None, elastic_pack: Any = None, splunk_pack: Any = None) -> None:
        """Query Sigma, Elastic & Splunk packs to cross-reference shared ATT&CK technique IDs."""
        for rule in self.dictionary.list_all_rules():
            rid = rule.id.lower()
            matching_sigmas = set()
            matching_elastics = set()
            matching_splunks = set()

            for tech_id in rule.attack_techniques:
                # 1. Sigma
                if sigma_pack:
                    try:
                        sigma_rules = sigma_pack.query_service.find_by_attack(tech_id)
                        for sr in sigma_rules:
                            matching_sigmas.add(sr.id.lower())
                    except Exception:
                        pass
                
                # 2. Elastic
                if elastic_pack:
                    try:
                        elastic_rules = elastic_pack.query_service.find_by_attack(tech_id)
                        for er in elastic_rules:
                            matching_elastics.add(er.id.lower())
                    except Exception:
                        pass

                # 3. Splunk
                if splunk_pack:
                    try:
                        splunk_rules = splunk_pack.query_service.find_by_attack(tech_id)
                        for spr in splunk_rules:
                            matching_splunks.add(spr.id.lower())
                    except Exception:
                        pass

            self._rule_to_sigma[rid] = matching_sigmas
            for sid in matching_sigmas:
                self._sigma_to_rules.setdefault(sid, set()).add(rid)

            self._rule_to_elastic[rid] = matching_elastics
            for eid in matching_elastics:
                self._elastic_to_rules.setdefault(eid, set()).add(rid)

            self._rule_to_splunk[rid] = matching_splunks
            for spid in matching_splunks:
                self._splunk_to_rules.setdefault(spid, set()).add(rid)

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

    def get_elastics(self, rule_id: str) -> List[str]:
        return sorted(list(self._rule_to_elastic.get(rule_id.lower(), set())))

    def get_rules_for_elastic(self, elastic_id: str) -> List[str]:
        return sorted(list(self._elastic_to_rules.get(elastic_id.lower(), set())))

    def get_splunks(self, rule_id: str) -> List[str]:
        return sorted(list(self._rule_to_splunk.get(rule_id.lower(), set())))

    def get_rules_for_splunk(self, splunk_id: str) -> List[str]:
        return sorted(list(self._splunk_to_rules.get(splunk_id.lower(), set())))
