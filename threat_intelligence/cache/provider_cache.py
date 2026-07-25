"""
GhostRoute — Provider Lookup Cache
=====================================
Caches raw ReputationScores for individual providers to respect rate/API limits.
"""

from __future__ import annotations

import time
from typing import Dict, Optional, Tuple
from threat_intelligence.models import ReputationScore


class ProviderCache:
    """
    Caches provider-specific ReputationScore queries keyed by provider name and lookup value.
    """

    def __init__(self, default_ttl: int = 3600) -> None:
        self.default_ttl = default_ttl
        self._cache: Dict[Tuple[str, str], Tuple[ReputationScore, float]] = {}

    def get(self, provider_name: str, ioc_value: str) -> Optional[ReputationScore]:
        """Retrieve cached reputation score if available and not expired."""
        key = (provider_name.lower().strip(), ioc_value.lower().strip())
        if key not in self._cache:
            return None

        score, expiry = self._cache[key]
        if time.time() > expiry:
            del self._cache[key]
            return None

        return score

    def set(self, provider_name: str, ioc_value: str, score: ReputationScore, ttl: Optional[int] = None) -> None:
        """Cache a provider lookup result."""
        key = (provider_name.lower().strip(), ioc_value.lower().strip())
        duration = ttl if ttl is not None else self.default_ttl
        expiry = time.time() + duration
        self._cache[key] = (score, expiry)

    def clear(self) -> None:
        """Clear all cached entries."""
        self._cache.clear()

    def size(self) -> int:
        """Return the number of active cached items."""
        now = time.time()
        expired = [k for k, (_, exp) in self._cache.items() if now > exp]
        for k in expired:
            del self._cache[k]
        return len(self._cache)
