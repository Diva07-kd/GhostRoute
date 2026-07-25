"""
GhostRoute — Feature Vector Schema (Phase 2)
=============================================
`FeatureVector` is the output contract of the Feature Engineering phase and
the *input* contract for downstream stages.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator


class TemporalFeatures(BaseModel):
    """Temporal and timing behaviors."""
    model_config = ConfigDict(extra="ignore")

    hour_of_day: float = Field(ge=0.0, le=23.0)
    day_of_week: float = Field(ge=0.0, le=6.0)
    is_off_hours: bool
    seconds_since_last_event_for_src_entity: float | None = None
    authentication_burst_count: float = 0.0
    failed_login_ratio: float = 0.0
    successful_login_ratio: float = 0.0
    mean_interarrival_time: float = 0.0
    login_frequency: float = 0.0
    beacon_interval_mean: float = 0.0
    beacon_interval_std: float = 0.0
    time_since_last_same_user: float | None = None
    time_since_last_same_host: float | None = None
    time_since_last_lateral_move: float | None = None
    rapid_reauthentication: bool = False
    authentication_entropy: float = 0.0


class GraphFeatures(BaseModel):
    """Topology and graph structural features."""
    model_config = ConfigDict(extra="ignore")

    host_degree: float = 0.0
    host_in_degree: float = 0.0
    host_out_degree: float = 0.0
    betweenness_centrality: float = 0.0
    closeness_centrality: float = 0.0
    pagerank: float = 0.0
    host_centrality_rank: float = 0.0
    shared_neighbors: float = 0.0
    jaccard_similarity: float = 0.0
    graph_distance: float = -1.0
    common_parent_hosts: float = 0.0
    entity_revisit_count: float = 0.0
    pivot_host_score: float = 0.0
    community_membership: float = 0.0
    bridge_node_score: float = 0.0


class BehaviourFeatures(BaseModel):
    """Lateral movement and attack pattern behaviors."""
    model_config = ConfigDict(extra="ignore")

    src_dst_pair_prior_count: int = Field(default=0, ge=0)
    src_dst_pair_is_novel: bool = True
    dst_entity_fanout_for_src_entity: int = Field(default=0, ge=0)
    event_type_prior_count_for_src_entity: int = Field(default=0, ge=0)
    lateral_speed: float = 0.0
    privilege_escalation_depth: float = 0.0
    credential_reuse_score: float = 0.0
    admin_tool_usage_count: float = 0.0
    service_creation_frequency: float = 0.0
    process_injection_indicator: bool = False
    remote_execution_count: float = 0.0
    credential_access_frequency: float = 0.0
    unique_destination_count: float = 0.0
    unique_source_count: float = 0.0
    session_overlap_score: float = 0.0
    host_hopping_rate: float = 0.0
    command_diversity: float = 0.0
    living_off_the_land_score: float = 0.0
    recon_activity_score: float = 0.0


class ProcessFeatures(BaseModel):
    """Process context, rarity, and parent-child consistency."""
    model_config = ConfigDict(extra="ignore")

    process_prior_count_for_src_entity: int | None = Field(default=None, ge=0)
    process_chain_depth: float = 0.0
    parent_process_depth: float = 0.0
    child_process_count: float = 0.0
    ancestry_entropy: float = 0.0
    command_line_similarity: float = 0.0
    process_rarity: float = 0.0
    new_process_after_login: bool = False
    service_spawn_depth: float = 0.0
    parent_child_consistency: float = 1.0
    process_transition_probability: float = 1.0


class FeatureVector(BaseModel):
    """
    Structured representation of a single CanonicalEvent's feature vectors.
    Supports backward compatibility with the legacy flat model interface.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=False,
    )

    # Join key + passthroughs
    event_id: str
    timestamp: datetime
    src_entity: str
    dst_entity: str | None = None
    event_type: str
    technique_label: str | None = None

    # Nested groupings (Feature categories)
    temporal: TemporalFeatures
    graph: GraphFeatures
    behaviour: BehaviourFeatures
    process: ProcessFeatures

    @model_validator(mode="before")
    @classmethod
    def preprocess_flat_fields(cls, data: Any) -> Any:
        """Permit loading of legacy flat JSON data by mapping fields dynamically."""
        if not isinstance(data, dict):
            return data

        # Map temporal features
        if "temporal" not in data:
            data["temporal"] = {
                "hour_of_day": float(data.get("hour_of_day", 0.0)),
                "day_of_week": float(data.get("day_of_week", 0.0)),
                "is_off_hours": data.get("is_off_hours", False),
                "seconds_since_last_event_for_src_entity": data.get("seconds_since_last_event_for_src_entity"),
                "authentication_burst_count": float(data.get("authentication_burst_count", 0.0)),
                "failed_login_ratio": float(data.get("failed_login_ratio", 0.0)),
                "successful_login_ratio": float(data.get("successful_login_ratio", 0.0)),
                "mean_interarrival_time": float(data.get("mean_interarrival_time", 0.0)),
                "login_frequency": float(data.get("login_frequency", 0.0)),
                "beacon_interval_mean": float(data.get("beacon_interval_mean", 0.0)),
                "beacon_interval_std": float(data.get("beacon_interval_std", 0.0)),
                "time_since_last_same_user": data.get("time_since_last_same_user"),
                "time_since_last_same_host": data.get("time_since_last_same_host"),
                "time_since_last_lateral_move": data.get("time_since_last_lateral_move"),
                "rapid_reauthentication": data.get("rapid_reauthentication", False),
                "authentication_entropy": float(data.get("authentication_entropy", 0.0)),
            }

        # Map graph features
        if "graph" not in data:
            data["graph"] = {
                "host_degree": float(data.get("host_degree", 0.0)),
                "host_in_degree": float(data.get("host_in_degree", 0.0)),
                "host_out_degree": float(data.get("host_out_degree", 0.0)),
                "betweenness_centrality": float(data.get("betweenness_centrality", 0.0)),
                "closeness_centrality": float(data.get("closeness_centrality", 0.0)),
                "pagerank": float(data.get("pagerank", 0.0)),
                "host_centrality_rank": float(data.get("host_centrality_rank", 0.0)),
                "shared_neighbors": float(data.get("shared_neighbors", 0.0)),
                "jaccard_similarity": float(data.get("jaccard_similarity", 0.0)),
                "graph_distance": float(data.get("graph_distance", -1.0)),
                "common_parent_hosts": float(data.get("common_parent_hosts", 0.0)),
                "entity_revisit_count": float(data.get("entity_revisit_count", 0.0)),
                "pivot_host_score": float(data.get("pivot_host_score", 0.0)),
                "community_membership": float(data.get("community_membership", 0.0)),
                "bridge_node_score": float(data.get("bridge_node_score", 0.0)),
            }

        # Map behaviour features
        if "behaviour" not in data:
            data["behaviour"] = {
                "src_dst_pair_prior_count": data.get("src_dst_pair_prior_count", 0),
                "src_dst_pair_is_novel": data.get("src_dst_pair_is_novel", True),
                "dst_entity_fanout_for_src_entity": data.get("dst_entity_fanout_for_src_entity", 0),
                "event_type_prior_count_for_src_entity": data.get("event_type_prior_count_for_src_entity", 0),
                "lateral_speed": float(data.get("lateral_speed", 0.0)),
                "privilege_escalation_depth": float(data.get("privilege_escalation_depth", 0.0)),
                "credential_reuse_score": float(data.get("credential_reuse_score", 0.0)),
                "admin_tool_usage_count": float(data.get("admin_tool_usage_count", 0.0)),
                "service_creation_frequency": float(data.get("service_creation_frequency", 0.0)),
                "process_injection_indicator": data.get("process_injection_indicator", False),
                "remote_execution_count": float(data.get("remote_execution_count", 0.0)),
                "credential_access_frequency": float(data.get("credential_access_frequency", 0.0)),
                "unique_destination_count": float(data.get("unique_destination_count", 0.0)),
                "unique_source_count": float(data.get("unique_source_count", 0.0)),
                "session_overlap_score": float(data.get("session_overlap_score", 0.0)),
                "host_hopping_rate": float(data.get("host_hopping_rate", 0.0)),
                "command_diversity": float(data.get("command_diversity", 0.0)),
                "living_off_the_land_score": float(data.get("living_off_the_land_score", 0.0)),
                "recon_activity_score": float(data.get("recon_activity_score", 0.0)),
            }

        # Map process features
        if "process" not in data:
            data["process"] = {
                "process_prior_count_for_src_entity": data.get("process_prior_count_for_src_entity"),
                "process_chain_depth": float(data.get("process_chain_depth", 0.0)),
                "parent_process_depth": float(data.get("parent_process_depth", 0.0)),
                "child_process_count": float(data.get("child_process_count", 0.0)),
                "ancestry_entropy": float(data.get("ancestry_entropy", 0.0)),
                "command_line_similarity": float(data.get("command_line_similarity", 0.0)),
                "process_rarity": float(data.get("process_rarity", 0.0)),
                "new_process_after_login": data.get("new_process_after_login", False),
                "service_spawn_depth": float(data.get("service_spawn_depth", 0.0)),
                "parent_child_consistency": float(data.get("parent_child_consistency", 1.0)),
                "process_transition_probability": float(data.get("process_transition_probability", 1.0)),
            }

        # Remove flat keys to avoid extra="forbid" validation errors
        flat_keys = [
            "hour_of_day", "day_of_week", "is_off_hours", "seconds_since_last_event_for_src_entity",
            "authentication_burst_count", "failed_login_ratio", "successful_login_ratio",
            "mean_interarrival_time", "login_frequency", "beacon_interval_mean", "beacon_interval_std",
            "time_since_last_same_user", "time_since_last_same_host", "time_since_last_lateral_move",
            "rapid_reauthentication", "authentication_entropy",
            
            "host_degree", "host_in_degree", "host_out_degree", "betweenness_centrality",
            "closeness_centrality", "pagerank", "host_centrality_rank", "shared_neighbors",
            "jaccard_similarity", "graph_distance", "common_parent_hosts", "entity_revisit_count",
            "pivot_host_score", "community_membership", "bridge_node_score",
            
            "src_dst_pair_prior_count", "src_dst_pair_is_novel", "dst_entity_fanout_for_src_entity",
            "event_type_prior_count_for_src_entity", "lateral_speed", "privilege_escalation_depth",
            "credential_reuse_score", "admin_tool_usage_count", "service_creation_frequency",
            "process_injection_indicator", "remote_execution_count", "credential_access_frequency",
            "unique_destination_count", "unique_source_count", "session_overlap_score",
            "host_hopping_rate", "command_diversity", "living_off_the_land_score", "recon_activity_score",
            
            "process_prior_count_for_src_entity", "process_chain_depth", "parent_process_depth",
            "child_process_count", "ancestry_entropy", "command_line_similarity", "process_rarity",
            "new_process_after_login", "service_spawn_depth", "parent_child_consistency",
            "process_transition_probability",
        ]
        for key in flat_keys:
            data.pop(key, None)

        return data

    # ------------------------------------------------------------------
    # Computed fields for backward compatibility / flat accesses
    # ------------------------------------------------------------------

    @computed_field
    @property
    def hour_of_day(self) -> int:
        return int(round(self.temporal.hour_of_day))

    @computed_field
    @property
    def day_of_week(self) -> int:
        return int(round(self.temporal.day_of_week))

    @computed_field
    @property
    def is_off_hours(self) -> bool:
        return self.temporal.is_off_hours

    @computed_field
    @property
    def seconds_since_last_event_for_src_entity(self) -> float | None:
        return self.temporal.seconds_since_last_event_for_src_entity

    @computed_field
    @property
    def src_dst_pair_prior_count(self) -> int:
        return self.behaviour.src_dst_pair_prior_count

    @computed_field
    @property
    def src_dst_pair_is_novel(self) -> bool:
        return self.behaviour.src_dst_pair_is_novel

    @computed_field
    @property
    def process_prior_count_for_src_entity(self) -> int | None:
        return self.process.process_prior_count_for_src_entity

    @computed_field
    @property
    def dst_entity_fanout_for_src_entity(self) -> int:
        return self.behaviour.dst_entity_fanout_for_src_entity

    @computed_field
    @property
    def event_type_prior_count_for_src_entity(self) -> int:
        return self.behaviour.event_type_prior_count_for_src_entity

    # ------------------------------------------------------------------
    # Serialisation helpers
    # ------------------------------------------------------------------
    def to_jsonl_line(self) -> str:
        """Serialise to a single JSON line (no trailing newline)."""
        return self.model_dump_json()

    @classmethod
    def from_jsonl_line(cls, line: str) -> FeatureVector:
        """Deserialise from a single JSON line."""
        return cls.model_validate_json(line)


class FeaturizeSummary(BaseModel):
    """Summary of a single featurize_file() run."""
    model_config = ConfigDict(extra="forbid")

    input_path: str
    output_path: str
    total_events: int = 0
    labeled_events: int = 0
    events_with_process: int = 0
    processing_time_seconds: float = 0.0

    @property
    def label_coverage(self) -> float:
        """Fraction of events that have ground-truth labels."""
        if self.total_events == 0:
            return 0.0
        return self.labeled_events / self.total_events
