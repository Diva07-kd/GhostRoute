"""
GhostRoute — Attack Chain Builder
====================================
Consolidates individual paths into concurrent Attack Chains and Incident Candidates.
"""

from __future__ import annotations

import uuid
from typing import Dict, List, Set, Any
from attack_graph.models import AttackChain, AttackPath, AttackNode, AttackStage, IncidentCandidate
from attack_graph.attack_stage_classifier import AttackStageClassifier


class AttackChainBuilder:
    """
    Groups traversing paths into attacker operational campaigns and incidents.
    """

    def __init__(self) -> None:
        self.classifier = AttackStageClassifier()

    def build_chains(
        self,
        paths: List[AttackPath],
        nodes_map: Dict[str, AttackNode]
    ) -> List[AttackChain]:
        """Group overlapping attack paths into concurrent AttackChains."""
        chains: List[AttackChain] = []
        
        for path in paths:
            # Check if this path shares any node with an existing chain
            path_nodes = set(path.hops)
            merged = False
            
            for chain in chains:
                # Union of all node IDs currently in this chain's paths
                chain_nodes = set()
                for cp in chain.paths:
                    chain_nodes.update(cp.hops)
                
                # If there's an overlap, append path to this chain
                if path_nodes.intersection(chain_nodes):
                    # Re-create chain with added path
                    new_paths = chain.paths + [path]
                    
                    # Compile all stages
                    stages_set = {}
                    for p in new_paths:
                        for stage in self.classifier.classify_path_stages(p, nodes_map):
                            stages_set[stage.stage_name] = stage
                            
                    # Update chain
                    idx = chains.index(chain)
                    chains[idx] = AttackChain(
                        chain_id=chain.chain_id,
                        stages=list(stages_set.values()),
                        paths=new_paths,
                        attribution=chain.attribution
                    )
                    merged = True
                    break
            
            if not merged:
                # Create a new chain
                stages = self.classifier.classify_path_stages(path, nodes_map)
                chains.append(
                    AttackChain(
                        chain_id=str(uuid.uuid4()),
                        stages=stages,
                        paths=[path],
                        attribution={}
                    )
                )

        return chains

    def build_incident_candidates(
        self,
        chains: List[AttackChain],
        nodes_map: Dict[str, AttackNode]
    ) -> List[IncidentCandidate]:
        """Aggregate related chains into high-level IncidentCandidates."""
        if not chains:
            return []

        candidates = []
        # Typically we combine closely related chains (e.g. sharing same hosts/users)
        # For simplicity and coverage, we group all chains into a single unified incident candidate 
        # representing the active intrusion session.
        comp_hosts = set()
        comp_users = set()
        max_score = 0.0
        
        for chain in chains:
            for path in chain.paths:
                max_score = max(max_score, path.risk_score)
                for nid in path.hops:
                    node = nodes_map.get(nid)
                    if node:
                        if node.node_type == "Host":
                            comp_hosts.add(node.name)
                        elif node.node_type == "User":
                            comp_users.add(node.name)

        # Infer root cause: find the first executed process or host node in the first path
        root_cause = "Unknown initial entry point."
        if chains and chains[0].paths:
            first_path = chains[0].paths[0]
            if first_path.hops:
                first_node = nodes_map.get(first_path.hops[0])
                if first_node:
                    root_cause = f"Activity initiated on node: {first_node.name} ({first_node.node_type})"

        candidates.append(
            IncidentCandidate(
                candidate_id=str(uuid.uuid4()),
                score=max_score,
                attack_chains=chains,
                compromised_hosts=sorted(list(comp_hosts)),
                compromised_users=sorted(list(comp_users)),
                root_cause=root_cause
            )
        )

        return candidates
