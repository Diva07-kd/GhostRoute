"""
GhostRoute — Critical Asset Identification & Prioritization
============================================================
Identifies critical AD assets (Domain Controllers, database servers, backup servers)
and returns priority boosts.
"""

from __future__ import annotations

# Expert-defined critical asset keyword mappings and their priority boosts
CRITICAL_ASSET_BOOSTS: dict[str, float] = {
    "dc": 1.35,
    "domain_controller": 1.35,
    "ad": 1.30,
    "active_directory": 1.30,
    "backup": 1.25,
    "database": 1.20,
    "db": 1.20,
    "sql": 1.20,
    "file_server": 1.15,
    "iam": 1.25,
    "admin": 1.25,
    "administrator": 1.25,
    "root": 1.25,
    "system": 1.20,
}


def is_critical_entity(entity: str) -> bool:
    """
    Check if a node/entity name contains any critical asset keywords.
    """
    name = entity.lower()
    for kw in CRITICAL_ASSET_BOOSTS:
        if kw in name:
            return True
    return False


def get_criticality_boost(entities: list[str]) -> float:
    """
    Computes the cumulative criticality boost multiplier for a list of entities (clamped to [1.0, 1.5]).
    """
    max_boost = 1.0
    for entity in entities:
        name = entity.lower()
        for kw, boost in CRITICAL_ASSET_BOOSTS.items():
            if kw in name:
                max_boost = max(max_boost, boost)
    return min(max_boost, 1.5)
