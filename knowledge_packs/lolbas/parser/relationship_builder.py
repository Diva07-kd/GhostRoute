"""
GhostRoute — LOLBAS Relationship Engine
=========================================
Builds and queries bidirectional relationships linking LOLBAS binaries to
MITRE ATT&CK techniques, Windows Events, and standard Capabilities.
"""

from __future__ import annotations

from typing import Dict, List, Set
from knowledge_packs.lolbas.parser.binary_dictionary import BinaryDictionary


class LolbasRelationshipBuilder:
    """
    Bidirectional relationship manager for LOLBAS entries.
    """

    def __init__(self, dictionary: BinaryDictionary) -> None:
        self.dictionary = dictionary

        # Bidirectional mapping indexes
        self._binary_to_techniques: Dict[str, Set[str]] = {}
        self._technique_to_binaries: Dict[str, Set[str]] = {}

        self._binary_to_events: Dict[str, Set[str]] = {}
        self._event_to_binaries: Dict[str, Set[str]] = {}

        self._binary_to_capabilities: Dict[str, Set[str]] = {}
        self._capability_to_binaries: Dict[str, Set[str]] = {}

        self._binary_to_ossem: Dict[str, Set[str]] = {}

        self._build_indexes()

    def _build_indexes(self) -> None:
        for entry in self.dictionary.list_all_entries():
            name = entry.name.lower()

            # 1. ATT&CK Techniques mapping
            techs = {t.upper() for t in entry.attack.techniques}
            self._binary_to_techniques[name] = techs
            for t in techs:
                self._technique_to_binaries.setdefault(t, set()).add(name)

            # 2. Windows Event IDs mapping
            events = set()
            for mapping in entry.windows_events:
                events.update(mapping.event_ids)
            self._binary_to_events[name] = events
            for e in events:
                self._event_to_binaries.setdefault(e, set()).add(name)

            # 3. Capabilities mapping
            caps = {c.lower() for c in entry.capabilities}
            self._binary_to_capabilities[name] = caps
            for c in caps:
                self._capability_to_binaries.setdefault(c, set()).add(name)

            # 4. OSSEM Fields mapping
            ossem_fields = set(entry.ossem.mapped_fields.values())
            self._binary_to_ossem[name] = ossem_fields

    def get_techniques(self, binary_name: str) -> List[str]:
        return sorted(list(self._binary_to_techniques.get(binary_name.lower(), set())))

    def get_binaries_for_technique(self, technique_id: str) -> List[str]:
        return sorted(list(self._technique_to_binaries.get(technique_id.upper(), set())))

    def get_events(self, binary_name: str) -> List[str]:
        return sorted(list(self._binary_to_events.get(binary_name.lower(), set())))

    def get_binaries_for_event(self, event_id: str) -> List[str]:
        return sorted(list(self._event_to_binaries.get(event_id, set())))

    def get_capabilities(self, binary_name: str) -> List[str]:
        return sorted(list(self._binary_to_capabilities.get(binary_name.lower(), set())))

    def get_binaries_for_capability(self, capability: str) -> List[str]:
        return sorted(list(self._capability_to_binaries.get(capability.lower(), set())))

    def get_ossem_fields(self, binary_name: str) -> List[str]:
        return sorted(list(self._binary_to_ossem.get(binary_name.lower(), set())))
