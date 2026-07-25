"""
GhostRoute — Path Suppression Engine
=====================================
Filters out low-confidence, duplicate, or structural fragment paths.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.reconstruction.schema import AttackPath


class PathSuppressionEngine:
    """
    Suppresses low-quality or structurally invalid attack paths.
    """

    @staticmethod
    def should_suppress(path: AttackPath, min_confidence: float = 0.15) -> bool:
        # 1. Suppress if path score/confidence is extremely low
        if path.path_score < min_confidence:
            return True

        # 2. Suppress if path has disconnected hops
        for i in range(len(path.hops) - 1):
            if path.hops[i].dst_entity != path.hops[i+1].src_entity:
                return True

        # 3. Suppress if path contains closed self-loops that reduce usability
        seen = set()
        for h in path.hops:
            if h.src_entity in seen and h.dst_entity in seen:
                # Closed loop between two nodes back-and-forth — suppress
                return True
            seen.add(h.src_entity)
            if h.dst_entity:
                seen.add(h.dst_entity)

        return False

    @classmethod
    def filter_paths(cls, paths: list[AttackPath], min_confidence: float = 0.15) -> list[AttackPath]:
        return [p for p in paths if not cls.should_suppress(p, min_confidence)]
