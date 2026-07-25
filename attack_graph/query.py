"""
GhostRoute — Attack Graph Query API
======================================
Exposes search interfaces to query compromise paths, stages, root causes, and host compromise status.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from attack_graph.models import AttackGraph, AttackPath, AttackChain, AttackNode, AttackStage, IncidentCandidate
from attack_graph.attack_stage_classifier import AttackStageClassifier


class AttackGraphQueryService:
    """
    Search and analytics query APIs for Attack Graph structures.
    """

    def __init__(
        self,
        graph: AttackGraph,
        paths: List[AttackPath],
        chains: List[AttackChain],
        candidates: List[IncidentCandidate],
        nodes_map: Dict[str, AttackNode]
    ) -> None:
        self.graph = graph
        self.paths = paths
        self.chains = chains
        self.candidates = candidates
        self.nodes_map = nodes_map
        self.classifier = AttackStageClassifier()

    def get_attack_graph(self) -> AttackGraph:
        """Return the complete AttackGraph model."""
        return self.graph

    def get_attack_paths(self) -> List[AttackPath]:
        """Return all reconstructed chronological paths."""
        return self.paths

    def get_attack_chain(self, chain_id: str) -> Optional[AttackChain]:
        """Lookup an AttackChain by its UUID."""
        key = chain_id.strip()
        for chain in self.chains:
            if chain.chain_id == key:
                return chain
        return None

    def get_attack_stage(self, stage_name: str) -> List[AttackStage]:
        """Get all stage occurrences matching a specific kill chain tactic (e.g. Credential Access)."""
        key = stage_name.lower().strip()
        results = []
        for chain in self.chains:
            for stage in chain.stages:
                if stage.stage_name.lower() == key:
                    results.append(stage)
        return results

    def get_root_cause(self) -> str:
        """Infers the initial root cause of the compromises."""
        if self.candidates:
            return self.candidates[0].root_cause
        return "No incident candidate detected."

    def get_initial_access(self) -> List[AttackNode]:
        """Find nodes identified under the Initial Access stage."""
        results = []
        for node in self.graph.nodes:
            if self.classifier.classify_node(node) == "Initial Access":
                results.append(node)
        return results

    def get_lateral_movement(self) -> List[AttackNode]:
        """Find nodes identified under the Lateral Movement stage."""
        results = []
        for node in self.graph.nodes:
            if self.classifier.classify_node(node) == "Lateral Movement":
                results.append(node)
        return results

    def get_compromised_hosts(self) -> List[str]:
        """Get the names of all compromised hostnames."""
        if self.candidates:
            return self.candidates[0].compromised_hosts
        return []
