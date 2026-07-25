"""
GhostRoute — Attack Graph Pydantic Models
===========================================
Immutable Pydantic models representing Attack Graph nodes, edges, paths,
chains, stages, and incident candidates.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class BaseModelConfig(BaseModel):
    """Enforces immutability for all configurations."""

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class AttackNode(BaseModelConfig):
    """Represents a node in the reconstructed Attack Graph."""

    id: str = Field(..., description="STIX-like node identifier (e.g. host--<uuid>)")
    node_type: str = Field(
        ...,
        description="Node type (Host, User, Process, Service, Registry, Scheduled Task, IP, Domain, URL, Hash, Detection, Evidence, ATT&CK Technique, Threat Actor, Campaign, Malware)",
    )
    name: str = Field(..., description="Canonical entity label name")
    properties: Dict[str, Any] = Field(default_factory=dict, description="Metadata dictionary attributes")


class AttackEdge(BaseModelConfig):
    """Represents a relationship edge between AttackNodes."""

    id: str = Field(default_factory=lambda: f"relationship--{uuid.uuid4()}", description="Relationship edge identifier")
    source_ref: str = Field(..., description="Source node ID")
    target_ref: str = Field(..., description="Target node ID")
    relationship_type: str = Field(
        ...,
        description="Relation category (Created, Spawned, Connected, Executed, Authenticated, Read, Modified, Deleted, Downloaded, Uploaded, Injected, Correlated, Attributed, Observed)",
    )
    properties: Dict[str, Any] = Field(default_factory=dict, description="Edge metadata attributes")


class AttackGraph(BaseModelConfig):
    """Unified container for full reconstructed graphs."""

    nodes: List[AttackNode] = Field(default_factory=list)
    edges: List[AttackEdge] = Field(default_factory=list)


class AttackStage(BaseModelConfig):
    """Classified tactic stage mapping within the Mitre/Kill Chain framework."""

    stage_name: str = Field(
        ...,
        description="Tactic stage (Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Exfiltration, Impact)",
    )
    confidence: float = Field(default=50.0, description="Confidence rating for this classification stage (0 to 100)")
    associated_nodes: List[str] = Field(default_factory=list, description="Node IDs associated with this stage")


class AttackPath(BaseModelConfig):
    """Chronologically sorted sequence of nodes representing a loop-free attack traversal."""

    hops: List[str] = Field(..., description="List of node IDs in chronological traversal order")
    edges: List[str] = Field(..., description="List of edge IDs linking the hops")
    path_rank: float = Field(default=0.0, description="Weighted priority rank score (0 to 100)")
    risk_score: float = Field(default=0.0, description="Computed path risk rating")
    confidence_score: float = Field(default=50.0, description="Confidence calculation")
    timeline_consistent: bool = Field(default=True, description="Whether path satisfies absolute chronological ordering")


class AttackChain(BaseModelConfig):
    """A collection of related attack paths representing an attacker's campaign progression."""

    chain_id: str = Field(default_factory=lambda: str(uuid.uuid4()), description="Attack chain identifier")
    stages: List[AttackStage] = Field(default_factory=list, description="Attack stages identified in chain")
    paths: List[AttackPath] = Field(default_factory=list, description="Attack paths included in chain")
    attribution: Dict[str, Any] = Field(
        default_factory=dict, description="Attributed CTI metadata details (Actor, Malware, Campaign)"
    )


class IncidentCandidate(BaseModelConfig):
    """Top-level incident wrapper combining concurrent attack chains into a single alert profile."""

    candidate_id: str = Field(default_factory=lambda: str(uuid.uuid4()), description="Incident candidate ID")
    score: float = Field(default=0.0, description="Overall incident severity score (0 to 100)")
    attack_chains: List[AttackChain] = Field(default_factory=list)
    compromised_hosts: List[str] = Field(default_factory=list, description="List of compromised hostname IDs")
    compromised_users: List[str] = Field(default_factory=list, description="List of compromised username IDs")
    root_cause: str = Field(..., description="Inferred initial access / root cause event summary description")
