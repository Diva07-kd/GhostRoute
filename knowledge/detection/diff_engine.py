"""
GhostRoute — Detection Rule Version Diff Engine
"""

from __future__ import annotations

from typing import Dict, Any, List
from .models import DetectionBundle


class DetectionDiffEngine:
    """
    Compares two DetectionBundles to discover changes.
    """

    def compare_bundles(self, old_bundle: DetectionBundle, new_bundle: DetectionBundle) -> Dict[str, Any]:
        added = []
        removed = []
        modified_metadata = []
        modified_logic = []
        deprecated = []

        old_rules = old_bundle.rules
        new_rules = new_bundle.rules

        for rid, n_rule in new_rules.items():
            if rid not in old_rules:
                added.append(rid)
            else:
                o_rule = old_rules[rid]
                if n_rule.rule_hash != o_rule.rule_hash:
                    if n_rule.detection_logic != o_rule.detection_logic:
                        modified_logic.append(rid)
                    else:
                        modified_metadata.append(rid)
                if n_rule.status in ["deprecated", "revoked"] and o_rule.status not in ["deprecated", "revoked"]:
                    deprecated.append(rid)

        for rid in old_rules.keys():
            if rid not in new_rules:
                removed.append(rid)

        return {
            "added_rules": added,
            "removed_rules": removed,
            "modified_metadata_rules": modified_metadata,
            "modified_logic_rules": modified_logic,
            "deprecated_rules": deprecated
        }
