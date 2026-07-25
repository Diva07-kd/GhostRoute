"""
GhostRoute — MITRE ATT&CK Query API Interface
"""

from __future__ import annotations

from typing import List, Optional, Any
from .object_registry import ObjectRegistry
from .search_engine import ATTACKSearchEngine
from .relationship_engine import RelationshipEngine
from .models import (
    Technique, SubTechnique, AttackTactic, ThreatGroup,
    Malware, Tool, Campaign, Mitigation, DataSource, DataComponent
)


class ATTACKQueryService:
    """
    Exposes primary methods for querying MITRE objects and resolving relationship links.
    """

    def __init__(
        self,
        registry: ObjectRegistry,
        search_engine: ATTACKSearchEngine,
        rel_engine: RelationshipEngine
    ):
        self.registry = registry
        self.search_engine = search_engine
        self.rel_engine = rel_engine

    def get_technique(self, technique_id: str) -> Optional[Technique]:
        obj = self.registry.get_by_id(technique_id)
        return obj if isinstance(obj, Technique) else None

    def get_subtechnique(self, subtechnique_id: str) -> Optional[SubTechnique]:
        obj = self.registry.get_by_id(subtechnique_id)
        return obj if isinstance(obj, SubTechnique) else None

    def get_tactic(self, tactic_id_or_shortname: str) -> Optional[AttackTactic]:
        obj = self.registry.get_by_id(tactic_id_or_shortname)
        if isinstance(obj, AttackTactic):
            return obj
            
        # Try lookup by short name
        for t in self.registry.get_by_type("tactic"):
            if t.short_name.lower() == tactic_id_or_shortname.lower():
                return t
        return None

    def get_group(self, group_id: str) -> Optional[ThreatGroup]:
        obj = self.registry.get_by_id(group_id)
        return obj if isinstance(obj, ThreatGroup) else None

    def get_tool(self, tool_id: str) -> Optional[Tool]:
        obj = self.registry.get_by_id(tool_id)
        return obj if isinstance(obj, Tool) else None

    def get_malware(self, malware_id: str) -> Optional[Malware]:
        obj = self.registry.get_by_id(malware_id)
        return obj if isinstance(obj, Malware) else None

    def get_campaign(self, campaign_id: str) -> Optional[Campaign]:
        obj = self.registry.get_by_id(campaign_id)
        return obj if isinstance(obj, Campaign) else None

    def get_mitigation(self, mitigation_id: str) -> Optional[Mitigation]:
        obj = self.registry.get_by_id(mitigation_id)
        return obj if isinstance(obj, Mitigation) else None

    def get_data_source(self, datasource_id: str) -> Optional[DataSource]:
        obj = self.registry.get_by_id(datasource_id)
        return obj if isinstance(obj, DataSource) else None

    def get_data_component(self, datacomponent_id: str) -> Optional[DataComponent]:
        obj = self.registry.get_by_id(datacomponent_id)
        return obj if isinstance(obj, DataComponent) else None

    def search(self, query: str) -> List[Any]:
        return self.search_engine.search(query)

    def search_by_platform(self, platform: str) -> List[Any]:
        return self.search_engine.search_by_platform(platform)

    def search_by_tactic(self, tactic: str) -> List[Any]:
        return self.search_engine.search_by_tactic(tactic)

    def search_by_detection(self, detection_keyword: str) -> List[Technique]:
        """
        Looks up techniques whose detection block mentions the keyword.
        """
        res = []
        kw = detection_keyword.lower()
        for t in self.registry.get_by_type("technique"):
            if t.detection and kw in t.detection.lower():
                res.append(t)
        return res

    def search_by_permission(self, permission: str) -> List[Any]:
        return self.search_engine.search_by_permission(permission)

    def search_by_relationship(
        self, source_id: str, relation_type: Optional[str] = None, direction: str = "out"
    ) -> List[Any]:
        return self.rel_engine.get_related_objects(source_id, relation_type, direction)
