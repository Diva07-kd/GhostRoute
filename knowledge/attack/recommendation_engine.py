"""
GhostRoute — MITRE ATT&CK Defense Recommendation Engine
"""

from __future__ import annotations

from typing import List, Dict, Any
from .object_registry import ObjectRegistry
from .relationship_engine import RelationshipEngine
from .models import Mitigation, DataSource


class ATTACKRecommendationEngine:
    """
    Formulates remediation advice and auditing recommendations for detected techniques.
    """

    def __init__(self, registry: ObjectRegistry, rel_engine: RelationshipEngine):
        self.registry = registry
        self.rel_engine = rel_engine

    def recommend_defenses(self, technique_ids: List[str]) -> Dict[str, Any]:
        """
        Calculates recommended mitigations and data source configurations.
        """
        recommended_mitigations: List[Mitigation] = []
        recommended_data_sources: List[DataSource] = []
        mitigation_ids = set()
        datasource_ids = set()

        for tid in technique_ids:
            # Get mitigations
            mitigations = self.rel_engine.get_related_objects(tid, "mitigates", "in")
            for mit in mitigations:
                if isinstance(mit, Mitigation) and mit.id not in mitigation_ids:
                    mitigation_ids.add(mit.id)
                    recommended_mitigations.append(mit)

            # Get data sources from technique data_sources field
            tech = self.registry.get_by_id(tid)
            if tech and hasattr(tech, "data_sources"):
                for ds_name in tech.data_sources:
                    ds = self.registry.get_by_name(ds_name)
                    if ds and ds.id not in datasource_ids:
                        datasource_ids.add(ds.id)
                        recommended_data_sources.append(ds)

        return {
            "remediation_mitigations": recommended_mitigations,
            "auditing_data_sources": recommended_data_sources,
            "summary_text": f"Remediation checklist matches {len(recommended_mitigations)} mitigations and {len(recommended_data_sources)} auditing sources."
        }
