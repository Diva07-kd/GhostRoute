"""
GhostRoute — Windows Event Query Service
==========================================
Provides advanced query filters, search patterns, autocomplete indexing,
and channel list selections for Windows Event Metadata.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.windows_events.models import WindowsEventMetadata
from knowledge_packs.windows_events.parser.event_dictionary import EventDictionary


class WindowsEventQueryService:
    """
    Search and query API service for Windows Event Metadata.
    """

    def __init__(self, dictionary: EventDictionary) -> None:
        self.dictionary = dictionary

    def get_event(self, event_id: str) -> Optional[WindowsEventMetadata]:
        return self.dictionary.get_event(event_id)

    def lookup_event_id(self, event_id: str) -> Optional[WindowsEventMetadata]:
        return self.get_event(event_id)

    def search(self, query: str) -> List[WindowsEventMetadata]:
        """Search Event IDs, descriptions, and categories by substring matching."""
        results = []
        q = query.lower()
        for meta in self.dictionary.list_all_events():
            if (
                q in meta.event_id
                or q in meta.description.lower()
                or q in meta.category.lower()
                or q in meta.provider.lower()
            ):
                results.append(meta)
        return sorted(results, key=lambda e: e.event_id)

    def autocomplete(self, prefix: str) -> List[Dict[str, str]]:
        """Return autocomplete suggestions for quick UI search inputs."""
        suggestions = []
        q = prefix.lower()
        for meta in self.dictionary.list_all_events():
            if meta.event_id.startswith(q) or q in meta.description.lower():
                suggestions.append({
                    "id": meta.event_id,
                    "name": f"Event {meta.event_id} - {meta.description[:40]}...",
                    "type": "event",
                })
            if len(suggestions) >= 10:
                break
        return suggestions

    def find_by_provider(self, provider: str) -> List[WindowsEventMetadata]:
        results = []
        q = provider.lower()
        for meta in self.dictionary.list_all_events():
            if q in meta.provider.lower():
                results.append(meta)
        return results

    def find_by_attack(self, technique_id: str) -> List[WindowsEventMetadata]:
        """Find events linked to a specific ATT&CK technique."""
        results = []
        q = technique_id.upper()
        for meta in self.dictionary.list_all_events():
            if meta.attack and any(q == t.upper() for t in meta.attack.techniques):
                results.append(meta)
        return results

    def find_by_datasource(self, datasource_name: str) -> List[WindowsEventMetadata]:
        """Find events mapped to an ATT&CK Data Source."""
        results = []
        q = datasource_name.lower()
        for meta in self.dictionary.list_all_events():
            if meta.attack and q in meta.attack.data_source.lower():
                results.append(meta)
        return results

    def find_by_channel(self, channel_name: str) -> List[WindowsEventMetadata]:
        results = []
        q = channel_name.lower()
        for meta in self.dictionary.list_all_events():
            if q in meta.channel.lower():
                results.append(meta)
        return results

    def find_by_severity(self, severity_level: str) -> List[WindowsEventMetadata]:
        results = []
        q = severity_level.lower()
        for meta in self.dictionary.list_all_events():
            if q == meta.severity.lower():
                results.append(meta)
        return results

    def list_security_events(self) -> List[WindowsEventMetadata]:
        return self.find_by_channel("Security")

    def list_sysmon_events(self) -> List[WindowsEventMetadata]:
        return self.find_by_channel("Microsoft-Windows-Sysmon/Operational")

    def list_powershell_events(self) -> List[WindowsEventMetadata]:
        return self.find_by_channel("Microsoft-Windows-PowerShell/Operational")
