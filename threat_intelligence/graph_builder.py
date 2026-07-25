"""
GhostRoute — Threat Graph Builder
====================================
Builds a directed NetworkX graph integrating Threat Indicators, Actors,
Campaigns, Malware Families, Techniques, and observed entities.
"""

from __future__ import annotations

import networkx as nx
from typing import List
from threat_intelligence.models import IOCRelationship, ThreatIntelRecord, ThreatActor, Campaign, MalwareFamily


class ThreatGraphBuilder:
    """
    Constructs MultiDiGraphs linking threat intelligence data to observed systems.
    """

    def build_threat_graph(
        self,
        records: List[ThreatIntelRecord],
        relationships: List[IOCRelationship],
        actors: List[ThreatActor],
        campaigns: List[Campaign],
        malware: List[MalwareFamily],
    ) -> nx.MultiDiGraph:
        """Construct a MultiDiGraph mapping the threat landscape and attributions."""
        graph = nx.MultiDiGraph()

        # 1. Add STIX Domain Object Nodes
        for rec in records:
            ind = rec.indicator
            graph.add_node(
                ind.id,
                node_type="indicator",
                ioc_type=ind.ioc_type,
                ioc_value=ind.ioc_value,
                risk_score=ind.risk_score,
                confidence=ind.confidence,
                source_providers=ind.source_providers,
                tags=ind.tags,
            )

            # Link observed entity directly to the indicator node
            entity_id = f"entity:{ind.ioc_value}"
            graph.add_node(entity_id, node_type="entity", ioc_type=ind.ioc_type, value=ind.ioc_value)
            graph.add_edge(entity_id, ind.id, key="matches", relationship_type="matches")

        for actor in actors:
            graph.add_node(
                actor.id,
                node_type="threat-actor",
                name=actor.name,
                description=actor.description,
                aliases=actor.aliases,
                techniques=actor.techniques,
            )

        for camp in campaigns:
            graph.add_node(
                camp.id,
                node_type="campaign",
                name=camp.name,
                description=camp.description,
                aliases=camp.aliases,
                techniques=camp.techniques,
            )

        for mal in malware:
            graph.add_node(
                mal.id,
                node_type="malware",
                name=mal.name,
                description=mal.description,
                aliases=mal.aliases,
                techniques=mal.techniques,
            )

        # 2. Add Relationship Edges (SROs)
        for rel in relationships:
            # Ensure target and source nodes are declared in the graph
            if not graph.has_node(rel.source_ref):
                # Auto-initialize technique node if it's an attack-pattern
                if rel.source_ref.startswith("attack-pattern--"):
                    tech = rel.source_ref.split("--")[-1]
                    graph.add_node(rel.source_ref, node_type="attack-pattern", name=tech)
                else:
                    graph.add_node(rel.source_ref, node_type="unknown")

            if not graph.has_node(rel.target_ref):
                if rel.target_ref.startswith("attack-pattern--"):
                    tech = rel.target_ref.split("--")[-1]
                    graph.add_node(rel.target_ref, node_type="attack-pattern", name=tech)
                else:
                    graph.add_node(rel.target_ref, node_type="unknown")

            graph.add_edge(
                rel.source_ref,
                rel.target_ref,
                key=rel.id,
                relationship_type=rel.relationship_type,
                description=rel.description,
            )

        return graph
