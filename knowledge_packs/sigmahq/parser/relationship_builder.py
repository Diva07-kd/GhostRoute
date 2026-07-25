"""
GhostRoute — SigmaHQ Rule Relationship Engine
===============================================
Indexes and queries bidirectional relationships linking Sigma rules to
MITRE ATT&CK techniques, Windows Event IDs, LOLBAS binaries, and OSSEM fields.
"""

from __future__ import annotations

from typing import Dict, List, Set
from knowledge_packs.sigmahq.models import SigmaRule
from knowledge_packs.sigmahq.parser.rule_dictionary import RuleDictionary


class SigmaRelationshipBuilder:
    """
    Bidirectional relationship manager for Sigma rules.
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

        self._build_indexes()

    def _build_indexes(self) -> None:
        for rule in self.dictionary.list_all_rules():
            rid = rule.id.lower()

            # 1. ATT&CK Techniques
            techs = {t.upper() for t in rule.attack_techniques}
            self._rule_to_techniques[rid] = techs
            for t in techs:
                self._technique_to_rules.setdefault(t, set()).add(rid)

            # 2. Windows Event IDs (extracted from logsources and event selections)
            events: Set[str] = set()
            # If sysmon, default to Sysmon events; if windows security, security events
            ls = rule.logsource
            if ls.service == "sysmon":
                # Check for EventID field in detection selections
                events.update(self._extract_event_ids_from_selections(rule))
            elif ls.product == "windows" and ls.service == "security":
                events.update(self._extract_event_ids_from_selections(rule))

            self._rule_to_events[rid] = events
            for e in events:
                self._event_to_rules.setdefault(e, set()).add(rid)

            # 3. LOLBAS Binaries (extracted from selections matching process filenames)
            lolbins = self._extract_lolbas_binaries(rule)
            self._rule_to_lolbas[rid] = lolbins
            for b in lolbins:
                self._lolbas_to_rules.setdefault(b, set()).add(rid)

            # 4. OSSEM Fields (extracted from selection keys)
            ossem_fields = self._extract_ossem_fields(rule)
            self._rule_to_ossem[rid] = ossem_fields
            for f in ossem_fields:
                self._ossem_to_rules.setdefault(f, set()).add(rid)

    def _extract_event_ids_from_selections(self, rule: SigmaRule) -> Set[str]:
        event_ids = set()
        for selection in rule.detection.selections.values():
            if not isinstance(selection, dict):
                continue
            for key, val in selection.items():
                k_clean = key.split("|")[0].lower()
                if k_clean in ("eventid", "event_id", "event_code"):
                    if isinstance(val, list):
                        event_ids.update([str(v) for v in val])
                    else:
                        event_ids.add(str(val))
        return event_ids

    def _extract_lolbas_binaries(self, rule: SigmaRule) -> Set[str]:
        # Typical LOLBins we look for
        known_lolbins = {"certutil.exe", "mshta.exe", "rundll32.exe", "pubprn.vbs", "setupapi.dll"}
        binaries = set()
        for selection in rule.detection.selections.values():
            if not isinstance(selection, dict):
                continue
            for key, val in selection.items():
                k_clean = key.split("|")[0].lower()
                if k_clean in ("image", "processname", "parentimage", "process_path"):
                    vals = val if isinstance(val, list) else [val]
                    for v in vals:
                        v_str = str(v).lower()
                        for lolbin in known_lolbins:
                            if lolbin in v_str:
                                binaries.add(lolbin)
        return binaries

    def _extract_ossem_fields(self, rule: SigmaRule) -> Set[str]:
        # Guess OSSEM field targets based on raw field name
        field_maps = {
            "image": "process.path",
            "commandline": "process.command_line",
            "parentimage": "process.parent_path",
            "user": "user.name",
            "eventid": "event_code",
            "sourceip": "network.source_ip",
            "destinationport": "network.dest_port",
        }
        ossem_fields = set()
        for selection in rule.detection.selections.values():
            if not isinstance(selection, dict):
                continue
            for key in selection.keys():
                k_clean = key.split("|")[0].lower()
                if k_clean in field_maps:
                    ossem_fields.add(field_maps[k_clean])
        return ossem_fields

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
