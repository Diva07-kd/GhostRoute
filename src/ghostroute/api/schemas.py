"""
GhostRoute API — Pydantic Response Schemas
==========================================
All request/response models for the REST API.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


class ArtifactStatus(BaseModel):
    path: str
    exists: bool
    size_bytes: int | None = None
    line_count: int | None = None


class HealthResponse(BaseModel):
    status: str = Field(..., description="'healthy' or 'degraded'")
    version: str
    artifacts: dict[str, ArtifactStatus]
    cache_hit: bool = False
    uptime_seconds: float | None = None
    ready: bool = False


# ---------------------------------------------------------------------------
# Dashboard Statistics
# ---------------------------------------------------------------------------


class RiskDistribution(BaseModel):
    low: int
    medium: int
    high: int
    critical: int
    total: int


class TechniqueFrequency(BaseModel):
    technique_id: str
    name: str
    tactic: str
    count: int


class EntityFanout(BaseModel):
    entity: str
    node_type: str
    outgoing_edges: int
    first_seen: str
    last_seen: str


class AgreementBreakdown(BaseModel):
    agrees: int
    disagrees: int
    rule_only: int
    anomaly_only: int


class TimelineBin(BaseModel):
    hour: str  # ISO hour string e.g. "2024-02-20T09"
    event_count: int
    flagged_count: int


class DashboardStats(BaseModel):
    total_evidence_packets: int
    total_attack_paths: int
    total_events: int
    total_entities: int
    total_graph_edges: int
    risk_distribution: RiskDistribution
    mean_risk_score: float
    mean_path_score: float
    mean_hops: float
    top_techniques: list[TechniqueFrequency]
    top_entities_by_fanout: list[EntityFanout]
    agreement_breakdown: AgreementBreakdown
    timeline_bins: list[TimelineBin]
    shap_failures: int
    distinct_techniques: int


# ---------------------------------------------------------------------------
# Evidence Packets
# ---------------------------------------------------------------------------


class ShapFeature(BaseModel):
    feature_name: str
    shap_value: float


class ObservedEventSummary(BaseModel):
    event_id: str
    src_entity: str
    dst_entity: str | None
    timestamp: str
    event_type: str | None = None


class DetectionEvidenceSummary(BaseModel):
    rule_match_ids: list[str]
    rule_derived_technique: str | None
    campaign_link_probability: float | None
    transition_confidence: float | None
    anomaly_score: float | None
    confidence_score: float | None = None
    ml_agreement: str
    shap_top_features: list[ShapFeature] | None


class HopSummary(BaseModel):
    event_id: str
    src_entity: str
    dst_entity: str | None
    timestamp: str
    rule_match_ids: list[str]
    rule_derived_technique: str | None
    ml_predicted_technique: str | None = None
    campaign_link_probability: float | None = None
    transition_confidence: float | None = None
    anomaly_score: float | None
    ml_agreement: str
    shap_top_features: list[ShapFeature] | None

    # New separated evidence summaries
    observed_event: ObservedEventSummary | None = None
    detection_evidence: DetectionEvidenceSummary | None = None


class AttackTechniqueInfo(BaseModel):
    technique_id: str
    name: str
    tactic: str


class EvidencePacketSummary(BaseModel):
    path_id: str
    entry_point: str
    terminal_point: str
    hop_count: int
    risk_score: float
    risk_tier: str
    time_span_seconds: float
    techniques: list[str]
    has_consensus: bool


class EvidencePacketDetail(BaseModel):
    path_id: str
    entry_point: str
    terminal_point: str
    hops: list[HopSummary]
    attack_techniques_observed: list[AttackTechniqueInfo]
    risk_score: float
    risk_tier: str
    narrative: str
    time_span_seconds: float


class PaginatedEvidenceResponse(BaseModel):
    items: list[EvidencePacketSummary]
    total: int
    page: int
    page_size: int
    pages: int


# ---------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------


class GraphNode(BaseModel):
    id: str
    node_type: str
    first_seen: str
    last_seen: str
    out_degree: int
    in_degree: int


class GraphEdge(BaseModel):
    source: str
    target: str
    event_id: str
    timestamp: str
    is_flagged: bool
    ml_agreement: str | None
    anomaly_score: float | None
    rule_derived_technique: str | None


class GraphPayload(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    node_count: int
    edge_count: int
    flagged_edge_count: int


# ---------------------------------------------------------------------------
# Attack Paths
# ---------------------------------------------------------------------------


class AttackPathSummary(BaseModel):
    path_id: str
    path_score: float
    hop_count: int
    entry_point: str
    terminal_point: str
    time_span_seconds: float
    risk_tier: str
    risk_score: float


class PaginatedPathsResponse(BaseModel):
    items: list[AttackPathSummary]
    total: int
    page: int
    page_size: int
    pages: int


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


class HistogramBin(BaseModel):
    bin_start: float
    bin_end: float
    count: int


class RuleMatchCount(BaseModel):
    rule_id: str
    rule_title: str
    technique: str
    count: int


class MetricsResponse(BaseModel):
    anomaly_score_histogram: list[HistogramBin]
    risk_score_histogram: list[HistogramBin]
    top_rule_matches: list[RuleMatchCount]
    detection_timeline: list[TimelineBin]
    technique_heatmap: list[dict[str, Any]]


# ---------------------------------------------------------------------------
# Dataset & Model metadata
# ---------------------------------------------------------------------------


class DatasetInfo(BaseModel):
    name: str
    path: str
    exists: bool
    size_bytes: int | None
    record_count: int | None
    description: str


class ModelInfo(BaseModel):
    name: str
    path: str
    meta_path: str
    exists: bool
    size_bytes: int | None
    metadata: dict[str, Any] | None
