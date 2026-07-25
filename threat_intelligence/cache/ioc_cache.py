"""
GhostRoute — Canonical IOC Cache
===================================
Memory cache to store resolved ThreatIntelRecord profiles for specific IOCs.
"""

from __future__ import annotations

import time
from typing import Dict, Optional
from threat_intelligence.models import ThreatIntelRecord


class IOCCache:
    """
    Thread-safe in-memory cache for fully resolved ThreatIntelRecords.
    """

    def __init__(self, default_ttl: int = 3600) -> None:
        self.default_ttl = default_ttl
        self._cache: Dict[str, tuple[ThreatIntelRecord, float]] = {}

    def get(self, ioc_value: str) -> Optional[ThreatIntelRecord]:
        """Retrieve a cached record if it exists and has not expired."""
        key = ioc_value.lower().strip()
        if key not in self._cache:
            return None

        record, expiry = self._cache[key]
        if time.time() > expiry:
            del self._cache[key]
            return None

        return record

    def set(self, ioc_value: str, record: ThreatIntelRecord, ttl: Optional[int] = None) -> None:
        """Store a resolved record in the cache with a specific TTL."""
        key = ioc_value.lower().strip()
        duration = ttl if ttl is not None else self.default_ttl
        expiry = time.time() + duration
        self._cache[key] = (record, expiry)

    def clear(self) -> None:
        """Wipe the cache."""
        self._cache.clear()

    def size(self) -> int:
        """Return the count of active cache items."""
        # Evict expired items first
        now = time.time()
        expired = [k for k, (_, exp) in self._cache.items() if now > exp]
        for k in expired:
            del self._cache[k]
        return len(self._cache)
