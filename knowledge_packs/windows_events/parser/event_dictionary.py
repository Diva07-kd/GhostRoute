"""
GhostRoute — Windows Event Central Dictionary Index
=====================================================
Aggregates all built-in Windows, Sysmon, PowerShell, Defender, and AD event configurations.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.windows_events.models import WindowsEventMetadata
from knowledge_packs.windows_events.parser.providers import PROVIDERS


class EventDictionary:
    """Central index of all registered Windows event metadata."""

    def __init__(self) -> None:
        self.events: Dict[str, WindowsEventMetadata] = {}
        self._load_builtin_events()

    def _load_builtin_events(self) -> None:
        for provider_name, event_map in PROVIDERS.items():
            for event_id, meta in event_map.items():
                # Store by Event ID key
                self.events[event_id] = meta

    def get_event(self, event_id: str) -> Optional[WindowsEventMetadata]:
        return self.events.get(event_id)

    def list_all_events(self) -> List[WindowsEventMetadata]:
        return list(self.events.values())
