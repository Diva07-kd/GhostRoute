"""
GhostRoute — OSSEM Query Service
==================================
Handles autocomplete suggestions, field searches, and log provider queries.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from knowledge_packs.ossem_pack.parser.provider_registry import ProviderRegistry
from knowledge_packs.ossem_pack.parser.validator import VALID_OSSEM_FIELDS


class OssemQueryService:
    """
    Search and query API service for OSSEM fields and registered log providers.
    """

    def __init__(self, registry: ProviderRegistry) -> None:
        self.registry = registry

    def get_field(self, field_name: str) -> Optional[Dict[str, Any]]:
        """Retrieve metadata description for a canonical field name."""
        if field_name in VALID_OSSEM_FIELDS:
            # Generate default field metadata summary
            entity, field = field_name.split(".", 1) if "." in field_name else ("", field_name)
            return {
                "name": field_name,
                "entity": entity,
                "field": field,
                "datatype": "str" if "port" not in field and "size" not in field else "int",
                "description": f"Normalized OSSEM {entity} {field} telemetry field.",
            }
        return None

    def get_provider(self, provider_name: str) -> Optional[Any]:
        """Lookup provider metadata by name."""
        return self.registry.lookup(provider_name)

    def search_fields(self, query: str) -> List[Dict[str, Any]]:
        """Search canonical fields matching the query substring."""
        results = []
        q = query.lower()
        for field in VALID_OSSEM_FIELDS:
            if q in field.lower():
                meta = self.get_field(field)
                if meta:
                    results.append(meta)
        return sorted(results, key=lambda f: f["name"])

    def lookup_provider(self, provider_name: str) -> Optional[Any]:
        """Alias for get_provider lookup."""
        return self.get_provider(provider_name)

    def autocomplete(self, prefix: str) -> List[Dict[str, str]]:
        """Return autocomplete suggestions for quick search dropdown boxes."""
        suggestions = []
        q = prefix.lower()

        # Check fields
        for field in VALID_OSSEM_FIELDS:
            if field.lower().startswith(q):
                suggestions.append({"id": field, "name": field, "type": "field"})
            if len(suggestions) >= 10:
                break

        # Check providers
        for prov in self.registry.list_providers():
            if prov.name.lower().startswith(q):
                suggestions.append({"id": prov.name, "name": prov.name, "type": "provider"})
            if len(suggestions) >= 15:
                break

        return suggestions
