"""
GhostRoute — MITRE ATT&CK Relationship Graph Builder
"""

from __future__ import annotations

import networkx as nx
from typing import Dict, Any
from .models import AttackBundle
from .object_registry import ObjectRegistry


class ATTACKGraphBuilder:
    """
    Builds a NetworkX MultiDiGraph representing the entire topology of ATT&CK relationships.
    """

    def __init__(self, registry: ObjectRegistry):
        self.registry = registry

    def build_graph(self, bundle: AttackBundle) -> nx.MultiDiGraph:
        """
        Populates node and edge parameters using resolved bundle elements.
        """
        graph = nx.MultiDiGraph()
        
        # 1. Add Tactic Nodes
        for tactic in bundle.tactics.values():
            graph.add_node(tactic.id, type="tactic", name=tactic.name, short_name=tactic.short_name)
            
        # 2. Add Technique Nodes
        for tech in bundle.techniques.values():
            graph.add_node(
                tech.id,
                type="technique",
                name=tech.name,
                platforms=",".join(tech.platforms),
                permissions=",".join(tech.permissions_required)
            )
            
        # 3. Add Other Object Nodes
        for grp in bundle.groups.values():
            graph.add_node(grp.id, type="group", name=grp.name)
        for mw in bundle.malware.values():
            graph.add_node(mw.id, type="malware", name=mw.name)
        for tl in bundle.tools.values():
            graph.add_node(tl.id, type="tool", name=tl.name)
        for cmp in bundle.campaigns.values():
            graph.add_node(cmp.id, type="campaign", name=cmp.name)
        for mit in bundle.mitigations.values():
            graph.add_node(mit.id, type="mitigation", name=mit.name)
        for ds in bundle.data_sources.values():
            graph.add_node(ds.id, type="data_source", name=ds.name)
        for dc in bundle.data_components.values():
            graph.add_node(dc.id, type="data_component", name=dc.name)
        for ast in bundle.assets.values():
            graph.add_node(ast.id, type="asset", name=ast.name)

        # 4. Add Relationship Edges
        for rel in bundle.relationships:
            src_obj = self.registry.get_by_id(rel.source_ref)
            tgt_obj = self.registry.get_by_id(rel.target_ref)
            
            if src_obj and tgt_obj:
                graph.add_edge(
                    src_obj.id,
                    tgt_obj.id,
                    key=rel.id,
                    relation_type=rel.type,
                    description=rel.description
                )
                
        return graph
