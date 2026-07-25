"""
GhostRoute — Blast Radius Scoping Engine
===========================================
Estimates affected systems, domains, network scopes, and credentials from graph nodes.
"""

from __future__ import annotations

from typing import List, Set
from incident_builder.models import BlastRadius, AffectedAsset
from incident_builder.asset_mapper import AssetMapper
from attack_graph.models import AttackGraph, AttackNode


class BlastRadiusEngine:
    """
    Computes compromised boundaries and affected entity groups.
    """

    def __init__(self) -> None:
        self.asset_mapper = AssetMapper()

    def calculate_blast_radius(self, graph: AttackGraph) -> BlastRadius:
        """Analyze attack graph nodes to catalog affected assets and boundaries."""
        hosts: Set[str] = set()
        users: Set[str] = set()
        creds: Set[str] = set()
        services: Set[str] = set()
        domains: Set[str] = set()
        segments: Set[str] = set()
        assets: List[AffectedAsset] = []

        for node in graph.nodes:
            t = node.node_type
            name = node.name

            # Map the node to an AffectedAsset
            asset = self.asset_mapper.map_node_to_asset(node)
            assets.append(asset)

            # Categorize the node types
            if t == "Host":
                hosts.add(name)
            elif t == "User":
                users.add(name)
                creds.add(name)
            elif t == "Service":
                services.add(name)
            elif t == "Domain":
                domains.add(name)
            elif t == "IP":
                # Deduce network segment
                if "." in name:
                    parts = name.split(".")
                    if len(parts) == 4:
                        segments.add(f"{parts[0]}.{parts[1]}.{parts[2]}.0/24")
                else:
                    segments.add(name)

        return BlastRadius(
            affected_hosts=sorted(list(hosts)),
            affected_users=sorted(list(users)),
            affected_credentials=sorted(list(creds)),
            affected_services=sorted(list(services)),
            affected_domains=sorted(list(domains)),
            affected_network_segments=sorted(list(segments)),
            affected_assets=assets
        )
