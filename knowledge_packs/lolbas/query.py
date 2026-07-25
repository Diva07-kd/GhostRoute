"""
GhostRoute — LOLBAS Query Service
===================================
Provides advanced query filters, autocomplete indexing,
and classification categories for LOLBAS entries.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.lolbas.models import LolbasEntry
from knowledge_packs.lolbas.parser.binary_dictionary import BinaryDictionary
from knowledge_packs.lolbas.parser.relationship_builder import LolbasRelationshipBuilder


class LolbasQueryService:
    """
    Search and query API service for the LOLBAS Knowledge Pack.
    """

    def __init__(self, dictionary: BinaryDictionary, relationships: LolbasRelationshipBuilder) -> None:
        self.dictionary = dictionary
        self.relationships = relationships

    def get_binary(self, name: str) -> Optional[LolbasEntry]:
        return self.dictionary.get_binary(name)

    def search(self, query: str) -> List[LolbasEntry]:
        """Search binary names, descriptions, or capabilities."""
        results = []
        q = query.lower()
        for entry in self.dictionary.list_all_entries():
            if (
                q in entry.name.lower()
                or q in entry.description.lower()
                or any(q in alias.lower() for alias in entry.aliases)
                or any(q in cap.lower() for cap in entry.capabilities)
            ):
                results.append(entry)
        return sorted(results, key=lambda b: b.name)

    def autocomplete(self, prefix: str) -> List[Dict[str, str]]:
        """Return autocomplete suggestions for quick search input boxes."""
        suggestions = []
        q = prefix.lower()
        for entry in self.dictionary.list_all_entries():
            if entry.name.lower().startswith(q) or any(alias.lower().startswith(q) for alias in entry.aliases):
                suggestions.append({
                    "id": entry.name,
                    "name": f"{entry.name} ({entry.type})",
                    "type": "binary",
                })
            if len(suggestions) >= 10:
                break
        return suggestions

    def find_by_capability(self, capability: str) -> List[LolbasEntry]:
        """Find binaries matching an abuse capability."""
        binaries = self.relationships.get_binaries_for_capability(capability)
        return [self.get_binary(b) for b in binaries if self.get_binary(b) is not None]

    def find_by_attack(self, technique_id: str) -> List[LolbasEntry]:
        """Find binaries linked to an ATT&CK technique."""
        binaries = self.relationships.get_binaries_for_technique(technique_id)
        return [self.get_binary(b) for b in binaries if self.get_binary(b) is not None]

    def find_by_windows_event(self, event_id: str) -> List[LolbasEntry]:
        """Find binaries whose execution generates a specific Windows Event ID."""
        binaries = self.relationships.get_binaries_for_event(event_id)
        return [self.get_binary(b) for b in binaries if self.get_binary(b) is not None]

    def find_by_ossem_field(self, ossem_field: str) -> List[LolbasEntry]:
        """Find binaries that map command telemetry into an OSSEM field."""
        results = []
        q = ossem_field.lower()
        for entry in self.dictionary.list_all_entries():
            if any(q in val.lower() for val in entry.ossem.mapped_fields.values()):
                results.append(entry)
        return results

    def find_by_category(self, category: str) -> List[LolbasEntry]:
        results = []
        q = category.lower()
        for entry in self.dictionary.list_all_entries():
            if any(q in cat.lower() for cat in entry.categories):
                results.append(entry)
        return results

    def list_download_tools(self) -> List[LolbasEntry]:
        return self.find_by_capability("Download")

    def list_execution_tools(self) -> List[LolbasEntry]:
        return self.find_by_capability("Execution")

    def list_persistence_tools(self) -> List[LolbasEntry]:
        return self.find_by_capability("Persistence")
