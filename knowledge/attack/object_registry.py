"""
GhostRoute — MITRE ATT&CK Object Registry
"""

from __future__ import annotations

import threading
from typing import Dict, Any, List, Optional
from .models import AttackBundle, Technique, AttackTactic


class ObjectRegistry:
    """
    Thread-safe registry indexing parsed ATT&CK objects by ID, type, and short name.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._bundle: Optional[AttackBundle] = None
        self._by_id: Dict[str, Any] = {}
        self._by_type: Dict[str, Dict[str, Any]] = {}
        self._by_name: Dict[str, Any] = {}
        self._by_stix_id: Dict[str, Any] = {}

    def clear(self):
        with self._lock:
            self._bundle = None
            self._by_id.clear()
            self._by_type.clear()
            self._by_name.clear()
            self._by_stix_id.clear()

    def register_bundle(self, bundle: AttackBundle):
        """
        Populates registry indices from an AttackBundle.
        """
        with self._lock:
            self._bundle = bundle
            self._by_id.clear()
            self._by_type.clear()
            self._by_name.clear()
            self._by_stix_id.clear()

            # Helper to register items
            def add_item(item: Any, item_type: str):
                self._by_id[item.id] = item
                if hasattr(item, "stix_id") and item.stix_id:
                    self._by_stix_id[item.stix_id] = item
                if item_type not in self._by_type:
                    self._by_type[item_type] = {}
                self._by_type[item_type][item.id] = item
                self._by_name[item.name.lower()] = item

            # Register all models
            for item in bundle.tactics.values():
                add_item(item, "tactic")
            for item in bundle.techniques.values():
                add_item(item, "technique")
            for item in bundle.mitigations.values():
                add_item(item, "mitigation")
            for item in bundle.groups.values():
                add_item(item, "group")
            for item in bundle.malware.values():
                add_item(item, "malware")
            for item in bundle.tools.values():
                add_item(item, "tool")
            for item in bundle.campaigns.values():
                add_item(item, "campaign")
            for item in bundle.data_sources.values():
                add_item(item, "data_source")
            for item in bundle.data_components.values():
                add_item(item, "data_component")
            for item in bundle.assets.values():
                add_item(item, "asset")

    def get_by_id(self, item_id: str) -> Optional[Any]:
        """
        Gets object by MITRE ID (e.g. T1566.001) or STIX ID.
        """
        with self._lock:
            return self._by_id.get(item_id) or self._by_stix_id.get(item_id)

    def get_by_name(self, name: str) -> Optional[Any]:
        """
        Gets object by case-insensitive name match.
        """
        with self._lock:
            return self._by_name.get(name.lower())

    def get_by_type(self, item_type: str) -> List[Any]:
        """
        Lists all objects of a given type.
        """
        with self._lock:
            return list(self._by_type.get(item_type, {}).values())

    def get_bundle(self) -> Optional[AttackBundle]:
        with self._lock:
            return self._bundle
