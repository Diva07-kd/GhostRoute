"""
GhostRoute — OSSEM Field Mapping Engine
=========================================
Handles key renaming, field alias resolutions, type casting, default value injections,
and type conversions for incoming raw log events.
"""

from __future__ import annotations

from typing import Any, Dict, Optional
import structlog

from knowledge_packs.ossem_pack.parser.provider_registry import ProviderMetadata

log = structlog.get_logger(__name__)


class MappingEngine:
    """
    Engine executing log key translation, datatype casting, and default value mapping.
    """

    def map_event_fields(
        self,
        raw_log: Dict[str, Any],
        provider: ProviderMetadata,
    ) -> Dict[str, Any]:
        """
        Translate raw event fields to canonical OSSEM dot-notation fields.
        Applies type conversions and default values.
        """
        mapped_data: Dict[str, Any] = {}

        # 1. Resolve alias and vendor-specific field mappings
        for raw_key, value in raw_log.items():
            canonical_field = provider.field_mappings.get(raw_key)
            if canonical_field:
                mapped_data[canonical_field] = value
            else:
                # Retain unmapped raw fields for fallback compat
                mapped_data[f"unmapped.{raw_key}"] = value

        # 2. Inject default values if not explicitly provided
        for canon_field, default_val in provider.default_values.items():
            if canon_field not in mapped_data:
                mapped_data[canon_field] = default_val

        # 3. Apply type conversions
        for canon_field, target_type in provider.type_conversions.items():
            if canon_field in mapped_data:
                val = mapped_data[canon_field]
                if val is not None:
                    try:
                        mapped_data[canon_field] = self._cast_type(val, target_type)
                    except Exception as exc:
                        log.debug(
                            "type_cast_failed",
                            field=canon_field,
                            value=val,
                            target_type=target_type,
                            error=str(exc),
                        )

        return mapped_data

    def _cast_type(self, val: Any, target_type: str) -> Any:
        if target_type == "int":
            return int(float(val)) if isinstance(val, (str, float)) else int(val)
        if target_type == "str":
            return str(val)
        if target_type == "bool":
            if isinstance(val, str):
                return val.lower() in ("true", "1", "yes", "y")
            return bool(val)
        if target_type == "float":
            return float(val)
        return val
