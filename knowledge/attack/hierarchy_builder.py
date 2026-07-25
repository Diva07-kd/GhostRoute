"""
GhostRoute — MITRE ATT&CK Sub-technique Hierarchy Builder
"""

from __future__ import annotations

from typing import Dict, List, Optional, Set
from .models import AttackBundle, Technique
from .object_registry import ObjectRegistry


class HierarchyBuilder:
    """
    Assembles technique-to-subtechnique trees and supports recursive lookup queries.
    """

    def __init__(self, registry: ObjectRegistry):
        self.registry = registry

    def build_hierarchy(self, bundle: AttackBundle):
        """
        Calculates and links parent-child techniques using direct ID linkages.
        """
        # Reset current technique mappings first
        for tech in bundle.techniques.values():
            tech.subtechniques = []

        # Populate child subtechniques list inside parent techniques
        for tech in bundle.techniques.values():
            if tech.parent_id:
                parent = bundle.techniques.get(tech.parent_id)
                if parent and tech.id not in parent.subtechniques:
                    parent.subtechniques.append(tech.id)

    def get_parent_technique(self, technique_id: str) -> Optional[Technique]:
        """
        Gets the direct parent technique of a sub-technique.
        """
        obj = self.registry.get_by_id(technique_id)
        if isinstance(obj, Technique) and obj.parent_id:
            parent = self.registry.get_by_id(obj.parent_id)
            if isinstance(parent, Technique):
                return parent
        return None

    def get_child_subtechniques(self, technique_id: str, recursive: bool = False) -> List[Technique]:
        """
        Lists child sub-techniques. Supports recursive scans.
        """
        res: List[Technique] = []
        visited: Set[str] = {technique_id}
        queue = [technique_id]

        while queue:
            curr_id = queue.pop(0)
            curr_obj = self.registry.get_by_id(curr_id)
            if not isinstance(curr_obj, Technique):
                continue
                
            for child_id in curr_obj.subtechniques:
                if child_id not in visited:
                    visited.add(child_id)
                    child = self.registry.get_by_id(child_id)
                    if isinstance(child, Technique):
                        res.append(child)
                        if recursive:
                            queue.append(child_id)
        return res
