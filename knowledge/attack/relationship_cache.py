"""
GhostRoute — MITRE ATT&CK Relationship Cache Manager
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Any


class RelationshipCache:
    """
    Saves built relationship lookups to disk to avoid traversing large relationship trees on reboot.
    """

    def __init__(self, cache_file: Path):
        self.cache_file = cache_file
        self._cache: Dict[str, Any] = {}

    def load_cache(self) -> bool:
        """
        Attempts to read cached relationship links from disk.
        """
        if not self.cache_file.exists():
            return False
        try:
            with open(self.cache_file, "r", encoding="utf-8") as f:
                self._cache = json.load(f)
            return True
        except Exception:
            return False

    def save_cache(self, out_edges: Dict[str, List[Any]], in_edges: Dict[str, List[Any]]) -> None:
        """
        Serializes current links to cache file.
        """
        serializable_out = {
            k: [rel_type for rel_type, _ in v] for k, v in out_edges.items()
        }
        serializable_in = {
            k: [rel_type for rel_type, _ in v] for k, v in in_edges.items()
        }
        self._cache = {
            "out_edges": serializable_out,
            "in_edges": serializable_in
        }
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.cache_file, "w", encoding="utf-8") as f:
                json.dump(self._cache, f, indent=2)
        except Exception:
            pass

    def get_cached_types(self, item_id: str, direction: str = "out") -> List[str]:
        """
        Returns cached relationship types.
        """
        key = "out_edges" if direction == "out" else "in_edges"
        return self._cache.get(key, {}).get(item_id, [])
