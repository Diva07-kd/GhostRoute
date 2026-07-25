"""
GhostRoute — Asset Mapper
===========================
Maps observed network and user nodes to asset criticality and type profiles.
"""

from __future__ import annotations

from typing import Dict, Any
from incident_builder.models import AffectedAsset
from attack_graph.models import AttackNode


class AssetMapper:
    """
    Categorizes entities by business risk and system priority.
    """

    def map_node_to_asset(self, node: AttackNode) -> AffectedAsset:
        """Map an AttackNode to an AffectedAsset with business criticality."""
        name = node.name.lower().strip()
        t = node.node_type
        
        criticality = "medium"

        # Host checks
        if t == "Host":
            if any(x in name for x in ("dc", "domain_controller", "prod", "database", "sql")):
                criticality = "critical"
            elif any(x in name for x in ("srv", "server")):
                criticality = "high"
            else:
                criticality = "medium"

        # User checks
        elif t == "User":
            if any(x in name for x in ("admin", "root", "system", "domain_admin", "cozy_bear")):
                criticality = "critical"
            elif any(x in name for x in ("svc", "service", "backup")):
                criticality = "high"
            else:
                criticality = "medium"

        # Service checks
        elif t == "Service":
            if any(x in name for x in ("lsass", "active_directory", "dns", "dhcp")):
                criticality = "critical"
            else:
                criticality = "medium"

        # IP/Domain checks
        elif t in ("IP", "Domain"):
            if "10." in name or "192.168." in name:
                criticality = "medium"
            else:
                criticality = "high"  # External/C2 hosts

        return AffectedAsset(
            asset_id=node.id,
            asset_type=t,
            name=node.name,
            criticality=criticality,
            properties=node.properties
        )
