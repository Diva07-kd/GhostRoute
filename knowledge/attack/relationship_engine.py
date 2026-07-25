"""
GhostRoute — MITRE ATT&CK Relationship Engine
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional, Tuple
from .models import AttackBundle, Relationship
from .object_registry import ObjectRegistry


class RelationshipEngine:
    """
    Parses and builds relationship edges between parsed threat intelligence models.
    """

    def __init__(self, registry: ObjectRegistry):
        self.registry = registry
        # Index relationships: source_id -> list of (rel_type, target_obj)
        self._out_edges: Dict[str, List[Tuple[str, Any]]] = {}
        # Index relationships: target_id -> list of (rel_type, source_obj)
        self._in_edges: Dict[str, List[Tuple[str, Any]]] = {}

    def build_relationships(self, bundle: AttackBundle):
        """
        Parses bundle relationship structures and indexes mappings.
        """
        self._out_edges.clear()
        self._in_edges.clear()

        # Build direct mapping
        for rel in bundle.relationships:
            # Find source and target objects in registry
            src_obj = self.registry.get_by_id(rel.source_ref)
            tgt_obj = self.registry.get_by_id(rel.target_ref)
            
            if not src_obj or not tgt_obj:
                # Log or skip orphan relationship refs
                continue
                
            src_id = src_obj.id
            tgt_id = tgt_obj.id

            # Add to out-edges
            if src_id not in self._out_edges:
                self._out_edges[src_id] = []
            self._out_edges[src_id].append((rel.type, tgt_obj))

            # Add to in-edges
            if tgt_id not in self._in_edges:
                self._in_edges[tgt_id] = []
            self._in_edges[tgt_id].append((rel.type, src_obj))

            # Post-parse linking: handle subtechnique-of or revoked-by directly
            if rel.type == "subtechnique-of" and hasattr(src_obj, "parent_id"):
                src_obj.parent_id = tgt_id
                if hasattr(tgt_obj, "subtechniques") and src_id not in tgt_obj.subtechniques:
                    tgt_obj.subtechniques.append(src_id)
            elif rel.type == "revoked-by" and hasattr(src_obj, "revoked_by"):
                src_obj.revoked = True
                src_obj.revoked_by = tgt_id

    def get_related_objects(
        self, item_id: str, relationship_type: Optional[str] = None, direction: str = "out"
    ) -> List[Any]:
        """
        Returns resolved objects connected to the given source/target by relation type.
        """
        res = []
        edges = self._out_edges if direction == "out" else self._in_edges
        
        for rel_type, obj in edges.get(item_id, []):
            if relationship_type is None or rel_type == relationship_type:
                res.append(obj)
        return res
