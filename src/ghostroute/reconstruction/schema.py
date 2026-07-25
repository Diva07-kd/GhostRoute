"""
GhostRoute — Path Reconstruction Schemas
========================================
Defines the schema for individual PathHops and complete AttackPaths reconstructed
across security log graphs.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator


class TransitionEdge(BaseModel):
    """
    Represents transition metrics for an adjacent chronological edge connection.
    """
    next_edge_id: str = Field(..., description="Target event/edge ID")
    campaign_link_probability: float = Field(..., description="Link probability from CCM")
    transition_confidence: float = Field(..., description="Transition confidence metric")


class PathHop(BaseModel):
    """
    Represents a single node-to-node hop in a reconstructed attack path.
    """

    event_id: str = Field(..., description="Unique event identifier")
    src_entity: str = Field(..., description="Source host/user")
    dst_entity: str = Field(..., description="Target host/user")
    timestamp: datetime = Field(..., description="Event timestamp (UTC timezone-aware)")
    event_type: str = Field(..., description="Normalised event type category")
    rule_match_ids: list[str] = Field(default_factory=list, description="Sigma rule matches")
    anomaly_score: float | None = Field(default=None, description="Continuous anomaly score intensity")
    campaign_link_probability: float | None = Field(default=None, description="Precomputed Campaign Continuity probability")
    transition_confidence: float | None = Field(default=None, description="Precomputed Transition Confidence")

    @field_validator("timestamp", mode="before")
    @classmethod
    def parse_datetime(cls, v: Any) -> datetime:
        if isinstance(v, str):
            return datetime.fromisoformat(v)
        return v


class AttackPath(BaseModel):
    """
    Represents a full multi-hop lateral movement / attack chain.
    """

    path_id: str = Field(..., description="Stable SHA-256 identifier based on hops sequence")
    hops: list[PathHop] = Field(..., description="Chronologically sorted path hops")
    entry_point: str = Field(..., description="Initial source entity of the path")
    terminal_point: str = Field(..., description="Final destination entity of the path")
    path_score: float = Field(..., description="Heuristic score of the attack path confidence")
    hop_count: int = Field(..., description="Total count of hops in the path")
    source_type: str = Field(..., description="Dataset provenance of the graph (e.g. lanl, goad)")
    route_rank: int | None = Field(default=None, description="APRPE Prioritized Route Rank")
    business_impact: str | None = Field(default=None, description="Calculated Business Impact Rating")
    reason_for_ranking: str | None = Field(default=None, description="Explainer reason why this route was prioritized")

    @classmethod
    def build(
        cls,
        hops: list[PathHop],
        path_score: float,
        source_type: str,
    ) -> AttackPath:
        """
        Helper method to construct an AttackPath with auto-computed stable ID and summary fields.
        """
        if not hops:
            raise ValueError("Attack path must contain at least one hop.")

        # Generate a stable path ID based on the ordered sequence of event IDs
        event_ids_str = ",".join(hop.event_id for hop in hops)
        path_id = hashlib.sha256(event_ids_str.encode("utf-8")).hexdigest()

        return cls(
            path_id=path_id,
            hops=hops,
            entry_point=hops[0].src_entity,
            terminal_point=hops[-1].dst_entity,
            path_score=path_score,
            hop_count=len(hops),
            source_type=source_type,
        )
