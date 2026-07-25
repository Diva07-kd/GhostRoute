"""
GhostRoute — MITRE ATT&CK Schema & Relationship Integrity Auditor
"""

from __future__ import annotations

from typing import List, Dict, Set
from .models import AttackBundle
from .object_registry import ObjectRegistry


class ATTACKIntegrityAuditor:
    """
    Validates semantic integrity constraints on parsed ATT&CK bundles.
    """

    def __init__(self, registry: ObjectRegistry):
        self.registry = registry

    def audit_integrity(self, bundle: AttackBundle) -> List[str]:
        """
        Runs checks for duplicates, cycles, missing parents, and orphans.
        """
        errors: List[str] = []
        
        # 1. Check for Duplicate IDs across Tactics and Techniques
        id_counts: Dict[str, int] = {}
        for tactic in bundle.tactics.values():
            id_counts[tactic.id] = id_counts.get(tactic.id, 0) + 1
        for tech in bundle.techniques.values():
            id_counts[tech.id] = id_counts.get(tech.id, 0) + 1
            
        duplicates = [k for k, v in id_counts.items() if v > 1]
        if duplicates:
            errors.append(f"Detected duplicate MITRE IDs in bundle: {duplicates}")

        # 2. Check for Orphan Relationships (references pointing to non-existent objects)
        for rel in bundle.relationships:
            src = self.registry.get_by_id(rel.source_ref)
            tgt = self.registry.get_by_id(rel.target_ref)
            if not src:
                errors.append(f"Relationship {rel.id} has orphaned source_ref: {rel.source_ref}")
            if not tgt:
                errors.append(f"Relationship {rel.id} has orphaned target_ref: {rel.target_ref}")

        # 3. Check for Circular parent-child hierarchies
        for tech in bundle.techniques.values():
            visited: Set[str] = set()
            curr = tech
            while curr and curr.parent_id:
                if curr.parent_id in visited:
                    errors.append(f"Circular parent-child hierarchy loop detected starting at {tech.id}")
                    break
                visited.add(curr.parent_id)
                parent = bundle.techniques.get(curr.parent_id)
                if not parent:
                    errors.append(f"Technique {curr.id} has missing parent technique reference: {curr.parent_id}")
                    break
                curr = parent

        return errors
