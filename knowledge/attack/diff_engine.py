"""
GhostRoute — MITRE ATT&CK Version Diff Engine
"""

from __future__ import annotations

from typing import Dict, Any, List
from .models import AttackBundle


class ATTACKDiffEngine:
    """
    Compares two AttackBundles to discover added, removed, modified, deprecated, and revoked elements.
    """

    def compare_bundles(self, bundle_a: AttackBundle, bundle_b: AttackBundle) -> Dict[str, List[str]]:
        """
        Runs comparative structural differences.
        """
        a_techs = bundle_a.techniques
        b_techs = bundle_b.techniques

        added = []
        removed = []
        modified = []
        deprecated = []
        revoked = []

        # Find added, modified, deprecated, and revoked
        for tid, t_b in b_techs.items():
            if tid not in a_techs:
                added.append(tid)
            else:
                t_a = a_techs[tid]
                # Compare basic details
                if t_a.name != t_b.name or t_a.description != t_b.description:
                    modified.append(tid)
                
                # State changes
                if t_b.deprecated and not t_a.deprecated:
                    deprecated.append(tid)
                if t_b.revoked and not t_a.revoked:
                    revoked.append(tid)

        # Find removed
        for tid in a_techs:
            if tid not in b_techs:
                removed.append(tid)

        return {
            "added_techniques": added,
            "removed_techniques": removed,
            "modified_techniques": modified,
            "newly_deprecated_techniques": deprecated,
            "newly_revoked_techniques": revoked
        }
