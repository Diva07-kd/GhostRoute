"""
GhostRoute — MITRE ATT&CK Version Manager
"""

from __future__ import annotations

from typing import Dict, List, Optional, Any
from .models import AttackVersion, Technique


class ATTACKVersionManager:
    """
    Manages loaded bundle release versions and filters deprecated/revoked techniques.
    """

    def __init__(self, current_version: AttackVersion):
        self.current_version = current_version
        self._deprecated_ids: List[str] = []
        self._revoked_ids: List[str] = []
        self._revocation_mappings: Dict[str, str] = {} # old_id -> new_id

    def register_metadata(self, techniques: List[Technique]):
        """
        Populates deprecation and revocation records from loaded techniques list.
        """
        self._deprecated_ids.clear()
        self._revoked_ids.clear()
        self._revocation_mappings.clear()

        for tech in techniques:
            if tech.deprecated:
                self._deprecated_ids.append(tech.id)
            if tech.revoked:
                self._revoked_ids.append(tech.id)
                if tech.revoked_by:
                    self._revocation_mappings[tech.id] = tech.revoked_by

    def get_version(self) -> str:
        return self.current_version.version

    def get_release_date(self) -> Optional[str]:
        return self.current_version.release_date

    def is_deprecated(self, object_id: str) -> bool:
        return object_id in self._deprecated_ids

    def is_revoked(self, object_id: str) -> bool:
        return object_id in self._revoked_ids

    def get_revocation_replacement(self, object_id: str) -> Optional[str]:
        return self._revocation_mappings.get(object_id)
