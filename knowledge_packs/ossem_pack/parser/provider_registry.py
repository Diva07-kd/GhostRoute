"""
GhostRoute — OSSEM Provider Registry
======================================
Manages registration, lookup, and metadata definition of telemetry providers.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional
import structlog

log = structlog.get_logger(__name__)


class ProviderMetadata:
    """Represents schemas, mapping configurations, and metadata for a provider."""

    def __init__(
        self,
        name: str,
        log_type: str,
        field_mappings: Dict[str, str],
        type_conversions: Dict[str, str],
        default_values: Dict[str, Any],
        required_fields: List[str],
        attack_mappings: Dict[str, tuple[str, str]],
        schema_version: str = "1.0.0",
        parser_version: str = "1.0.0",
    ) -> None:
        self.name = name
        self.log_type = log_type
        self.field_mappings = field_mappings
        self.type_conversions = type_conversions
        self.default_values = default_values
        self.required_fields = required_fields
        self.attack_mappings = attack_mappings
        self.schema_version = schema_version
        self.parser_version = parser_version


class ProviderRegistry:
    """Central thread-safe registry for telemetry log providers."""

    def __init__(self) -> None:
        self._providers: Dict[str, ProviderMetadata] = {}
        self._lock = threading.Lock()

    def register(self, provider: ProviderMetadata) -> None:
        """Register a provider mapping definition."""
        with self._lock:
            name = provider.name.lower()
            if name in self._providers:
                raise ValueError(f"Provider '{name}' is already registered.")
            self._providers[name] = provider
            log.info("provider_registered", name=name, log_type=provider.log_type)

    def lookup(self, name: str) -> Optional[ProviderMetadata]:
        """Lookup provider metadata by name."""
        with self._lock:
            return self._providers.get(name.lower())

    def list_providers(self) -> List[ProviderMetadata]:
        """List all registered providers."""
        with self._lock:
            return list(self._providers.values())

    def unregister(self, name: str) -> bool:
        """Unregister a provider by name."""
        with self._lock:
            key = name.lower()
            if key in self._providers:
                del self._providers[key]
                log.info("provider_unregistered", name=key)
                return True
            return False
