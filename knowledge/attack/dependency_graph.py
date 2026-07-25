"""
GhostRoute — MITRE ATT&CK Privilege and Platform Dependency Graph
"""

from __future__ import annotations

import networkx as nx
from typing import List, Dict
from .models import Technique


class ATTACKDependencyGraph:
    """
    Constructs a dependency graph showing how execution paths escalate across permissions and platforms.
    """

    def build_dependency_graph(self, techniques: List[Technique]) -> nx.DiGraph:
        """
        Creates directed edges indicating prerequisite paths between techniques.
        For example: a technique requiring 'User' permissions can escalate to a technique
        requiring 'Administrator' or 'SYSTEM' permissions if they share a platform.
        """
        dep_graph = nx.DiGraph()
        
        # Add nodes
        for tech in techniques:
            dep_graph.add_node(
                tech.id,
                name=tech.name,
                platforms=tech.platforms,
                permissions=tech.permissions_required
            )

        # Build cross-permission edges for privilege escalation tracking
        for t1 in techniques:
            for t2 in techniques:
                if t1.id == t2.id:
                    continue
                
                # Check for shared platforms
                shared_platforms = set(t1.platforms) & set(t2.platforms)
                if not shared_platforms:
                    continue

                # Privilege escalation dependency mapping:
                # If t1 requires "User" and t2 requires "SYSTEM" or "Administrator"
                t1_perms = {p.lower() for p in t1.permissions_required}
                t2_perms = {p.lower() for p in t2.permissions_required}

                if "user" in t1_perms and ("administrator" in t2_perms or "system" in t2_perms):
                    dep_graph.add_edge(
                        t1.id,
                        t2.id,
                        escalation_type="user_to_admin",
                        platforms=list(shared_platforms)
                    )

        return dep_graph
