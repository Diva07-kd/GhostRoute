"""
test_cache.py
=============
Tests the DataCache TTL and hit/miss behaviour.
"""

from __future__ import annotations

import time

import pytest

from ghostroute.api.services.cache import DataCache


def test_cache_set_and_get():
    c = DataCache(ttl_seconds=60)
    c.set("key1", {"value": 42})
    result = c.get("key1")
    assert result == {"value": 42}


def test_cache_miss_returns_none():
    c = DataCache(ttl_seconds=60)
    assert c.get("nonexistent") is None


def test_cache_has_returns_true_when_present():
    c = DataCache(ttl_seconds=60)
    c.set("k", "v")
    assert c.has("k") is True


def test_cache_has_returns_false_when_absent():
    c = DataCache(ttl_seconds=60)
    assert c.has("missing") is False


def test_cache_expiry():
    c = DataCache(ttl_seconds=1)
    c.set("expiring", "data")
    assert c.get("expiring") == "data"
    time.sleep(1.1)
    assert c.get("expiring") is None


def test_cache_invalidate():
    c = DataCache(ttl_seconds=60)
    c.set("k", "v")
    c.invalidate("k")
    assert c.get("k") is None


def test_cache_clear():
    c = DataCache(ttl_seconds=60)
    c.set("a", 1)
    c.set("b", 2)
    c.clear()
    assert c.size == 0


def test_cache_size():
    c = DataCache(ttl_seconds=60)
    assert c.size == 0
    c.set("x", 1)
    c.set("y", 2)
    assert c.size == 2


def test_cache_overwrite():
    c = DataCache(ttl_seconds=60)
    c.set("k", "old")
    c.set("k", "new")
    assert c.get("k") == "new"
