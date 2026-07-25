"""
GhostRoute — MITRE ATT&CK Object Relationship Resolver
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional
from .object_registry import ObjectRegistry
from .relationship_engine import RelationshipEngine
from .models import Technique, Mitigation, ThreatGroup, DataComponent


class ATTACKResolver:
    """
    Traces links from detection alerts or techniques down to threat groups, malware, and mitigations.
    """

    def __init__(self, registry: ObjectRegistry, rel_engine: RelationshipEngine):
        self.registry = registry
        self.rel_engine = rel_engine

    def resolve_technique_context(self, technique_id: str) -> Dict[str, Any]:
        """
        Gathers mitigations, groups, tools, and components for a technique.
        """
        tech = self.registry.get_by_id(technique_id)
        if not isinstance(tech, Technique):
            return {}

        # Query incoming mitigations
        mitigations = self.rel_engine.get_related_objects(technique_id, "mitigates", "in")
        
        # Query incoming detections (data components)
        detections = self.rel_engine.get_related_objects(technique_id, "detects", "in")
        
        # Query threat groups using this technique
        groups = self.rel_engine.get_related_objects(technique_id, "uses", "in")
        
        # Filter groups vs software
        using_groups = [g for g in groups if isinstance(g, ThreatGroup)]
        using_software = [s for s in groups if not isinstance(s, ThreatGroup)]

        return {
            "technique": tech,
            "mitigations": mitigations,
            "data_components": detections,
            "associated_groups": using_groups,
            "associated_software": using_software
        }
