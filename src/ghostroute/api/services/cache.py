"""
GhostRoute API — In-Memory Cache Service
=========================================
TTL-aware cache for expensive aggregation results.
Avoids re-scanning 11MB evidence JSONL on every dashboard request.
"""

from __future__ import annotations

import time
from typing import Any


class DataCache:
    """Simple TTL-based in-memory key-value cache."""

    def __init__(self, ttl_seconds: int = 300) -> None:
        self._ttl = ttl_seconds
        self._store: dict[str, tuple[Any, float]] = {}  # key → (value, expiry_ts)

    def get(self, key: str) -> Any | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        value, expiry = entry
        if time.monotonic() > expiry:
            del self._store[key]
            return None
        return value

    def set(self, key: str, value: Any) -> None:
        self._store[key] = (value, time.monotonic() + self._ttl)

    def invalidate(self, key: str) -> None:
        self._store.pop(key, None)

    def clear(self) -> None:
        self._store.clear()

    def has(self, key: str) -> bool:
        return self.get(key) is not None

    @property
    def size(self) -> int:
        return len(self._store)
