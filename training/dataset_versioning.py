"""
GhostRoute — Dataset Versioning & Registry
==========================================
Maintains reproducible version tags (v1 to v4) for the hybrid datasets.
"""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class DatasetVersionRegistry:
    """
    Computes a stable hash signature for mixed telemetry datasets to ensure reproducibility.
    """

    @staticmethod
    def generate_version_signature(events: list[CanonicalEvent]) -> str:
        # Concatenate sorted event IDs to create a unique content hash
        ids = sorted(e.event_id for e in events)
        hasher = hashlib.sha256()
        hasher.update(",".join(ids).encode("utf-8"))
        return hasher.hexdigest()
