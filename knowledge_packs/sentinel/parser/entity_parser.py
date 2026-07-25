"""
GhostRoute — Microsoft Sentinel Entity Mapping Parser
=======================================================
Parses user, host, IP, and file entity mapping definitions from Sentinel rules.
"""

from __future__ import annotations

from typing import Any, Dict, List

from knowledge_packs.sentinel.models import SentinelEntity


class SentinelEntityParser:
    """Parses entity mappings from raw rule configuration."""

    def parse_entities(self, data: Dict[str, Any]) -> List[SentinelEntity]:
        mappings: List[SentinelEntity] = []
        raw_mappings = data.get("entityMappings", [])
        if not raw_mappings:
            return []

        for mapping in raw_mappings:
            entity_type = str(mapping.get("entityType", ""))
            field_mappings: Dict[str, str] = {}
            
            for f_map in mapping.get("fieldMappings", []):
                identifier = f_map.get("identifier")
                column = f_map.get("columnName")
                if identifier and column:
                    field_mappings[str(identifier)] = str(column)
            
            if entity_type:
                mappings.append(SentinelEntity(
                    entity_type=entity_type,
                    field_mappings=field_mappings,
                ))

        return mappings
