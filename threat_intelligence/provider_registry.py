"""
GhostRoute — Threat Intelligence Provider Registry
=====================================================
Thread-safe central registry managing lifecycle registration and lookups
for external threat intelligence adapters.
"""

from __future__ import annotations

import threading
from typing import Dict, List, Optional
from threat_intelligence.providers.base import ThreatIntelProvider


class ProviderRegistry:
    """
    Central registry for Threat Intelligence adapters in GhostRoute.
    """

    def __init__(self) -> None:
        self._providers: Dict[str, ThreatIntelProvider] = {}
        self._lock = threading.RLock()

    def register(self, provider: ThreatIntelProvider) -> None:
        """Register a CTI provider instance."""
        with self._lock:
            name = provider.name.lower()
            if name in self._providers:
                raise ValueError(f"Provider '{name}' is already registered.")
            self._providers[name] = provider

    def unregister(self, name: str) -> None:
        """Unregister a CTI provider instance by name slug."""
        with self._lock:
            self._providers.pop(name.lower(), None)

    def lookup(self, name: str) -> Optional[ThreatIntelProvider]:
        """Lookup a registered provider by name slug."""
        with self._lock:
            return self._providers.get(name.lower())

    def list_providers(self) -> List[ThreatIntelProvider]:
        """List all registered provider instances."""
        with self._lock:
            return list(self._providers.values())
