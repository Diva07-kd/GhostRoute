"""
GhostRoute — Attack Route Ground Truth & Reconstruction Schemas
==============================================================
Defines the schema for ground-truth and predicted Campaign Attack Routes.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator


class RouteHop(BaseModel):
    """
    Represents a single step/event in an Attack Route.
    """
    model_config = ConfigDict(extra="ignore")

    event_id: str = Field(..., description="Unique event identifier")
    src_entity: str = Field(..., description="Source host/user")
    dst_entity: str | None = Field(None, description="Target host/user")
    timestamp: datetime = Field(..., description="Event timestamp (UTC timezone-aware)")
    event_type: str = Field(..., description="Normalised event type category")
    technique_label: str | None = Field(None, description="MITRE Technique label if present")
    rule_match_ids: list[str] = Field(default_factory=list, description="Associated Sigma rule matches")

    @field_validator("timestamp", mode="before")
    @classmethod
    def parse_datetime(cls, v: Any) -> datetime:
        if isinstance(v, str):
            return datetime.fromisoformat(v)
        return v


class AttackRoute(BaseModel):
    """
    Represents a full multi-hop, chronologically ordered attack path/campaign route.
    """
    model_config = ConfigDict(extra="ignore")

    route_id: str = Field(..., description="Stable SHA-256 identifier based on hops sequence")
    campaign_id: str = Field(..., description="Unique identifier for the attack campaign")
    start_time: datetime = Field(..., description="Timestamp of the first event in the route")
    end_time: datetime = Field(..., description="Timestamp of the last event in the route")
    ordered_nodes: list[str] = Field(..., description="Ordered list of entities traversed")
    ordered_edges: list[tuple[str, str]] = Field(..., description="Ordered list of node-to-node transitions")
    evidence_ids: list[str] = Field(default_factory=list, description="Rule matches/evidence identifiers along the route")
    associated_events: list[str] = Field(..., description="List of canonical event IDs belonging to the route")
    ground_truth_confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence level of route annotation")
    expected_final_target: str | None = Field(None, description="Expected critical target system")
    expected_privilege_level: str | None = Field(None, description="Max expected privilege tier reached")
    expected_exit_node: str | None = Field(None, description="Expected exit/exfiltration node")
    expected_route_length: int = Field(..., description="Number of hops in the route")
    expected_attack_outcome: str | None = Field(None, description="Outcome of the attack campaign")
    hops: list[RouteHop] = Field(..., description="Chronologically sorted route hops")

    @classmethod
    def build(
        cls,
        campaign_id: str,
        hops: list[RouteHop],
        ground_truth_confidence: float = 1.0,
        expected_final_target: str | None = None,
        expected_privilege_level: str | None = None,
        expected_exit_node: str | None = None,
        expected_attack_outcome: str | None = None,
    ) -> AttackRoute:
        """
        Helper method to construct an AttackRoute with auto-computed stable ID,
        timestamps, and traversal path list.
        """
        if not hops:
            raise ValueError("Attack route must contain at least one hop.")

        # Sort hops chronologically by timestamp
        sorted_hops = sorted(hops, key=lambda h: h.timestamp)

        # Generate a stable route ID based on the ordered sequence of event IDs
        event_ids_str = ",".join(hop.event_id for hop in sorted_hops)
        route_id = hashlib.sha256(event_ids_str.encode("utf-8")).hexdigest()

        # Compile ordered nodes and edges
        ordered_nodes = []
        if sorted_hops:
            ordered_nodes.append(sorted_hops[0].src_entity)
            for h in sorted_hops:
                if h.dst_entity:
                    ordered_nodes.append(h.dst_entity)

        ordered_edges = []
        for h in sorted_hops:
            if h.dst_entity:
                ordered_edges.append((h.src_entity, h.dst_entity))

        evidence_ids = []
        for h in sorted_hops:
            evidence_ids.extend(h.rule_match_ids)
        evidence_ids = list(set(evidence_ids))

        associated_events = [h.event_id for h in sorted_hops]

        return cls(
            route_id=route_id,
            campaign_id=campaign_id,
            start_time=sorted_hops[0].timestamp,
            end_time=sorted_hops[-1].timestamp,
            ordered_nodes=ordered_nodes,
            ordered_edges=ordered_edges,
            evidence_ids=evidence_ids,
            associated_events=associated_events,
            ground_truth_confidence=ground_truth_confidence,
            expected_final_target=expected_final_target,
            expected_privilege_level=expected_privilege_level,
            expected_exit_node=expected_exit_node,
            expected_route_length=len(sorted_hops),
            expected_attack_outcome=expected_attack_outcome,
            hops=sorted_hops,
        )
