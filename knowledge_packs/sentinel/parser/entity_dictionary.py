"""
GhostRoute — Microsoft Sentinel Entity Dictionary
=====================================================
Central index cataloging Sentinel entity classifications.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from knowledge_packs.sentinel.models import SentinelEntity


class EntityDictionary:
    """Catalog database indexing Sentinel entity mappings."""

    def __init__(self) -> None:
        self.entity_types: Dict[str, List[SentinelEntity]] = {}

    def register_entities(self, entities: List[SentinelEntity]) -> None:
        for entity in entities:
            etype = entity.entity_type.lower()
            self.entity_types.setdefault(etype, []).append(entity)

    def get_entities_by_type(self, entity_type: str) -> List[SentinelEntity]:
        return self.entity_types.get(entity_type.lower(), [])
