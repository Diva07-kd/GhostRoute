"""
GhostRoute — LOLBAS Binary Dictionary Catalog
================================================
Central index aggregating all Living-off-the-Land binaries, scripts, and DLLs.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.lolbas.models import LolbasEntry
from knowledge_packs.lolbas.parser.providers import PROVIDERS


class BinaryDictionary:
    """Central index of all registered LOLBAS entries."""

    def __init__(self) -> None:
        self.entries: Dict[str, LolbasEntry] = {}
        self._load_builtin_entries()

    def _load_builtin_entries(self) -> None:
        for category, entry_map in PROVIDERS.items():
            for name, entry in entry_map.items():
                self.entries[name.lower()] = entry

    def get_binary(self, name: str) -> Optional[LolbasEntry]:
        return self.entries.get(name.lower())

    def list_all_entries(self) -> List[LolbasEntry]:
        return list(self.entries.values())
