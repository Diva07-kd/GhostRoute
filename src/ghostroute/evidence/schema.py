"""
GhostRoute — Evidence Schemas
==============================
Defines the Pydantic models for compled HopEvidence and the unified EvidencePacket.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class ObservedEvent(BaseModel):
    """
    Metadata describing the raw transaction observed on the enterprise network.
    """
    event_id: str = Field(..., description="Unique event identifier")
    src_entity: str = Field(..., description="Source host/user")
    dst_entity: str | None = Field(default=None, description="Target host/user")
    timestamp: datetime = Field(..., description="Event timestamp (UTC timezone-aware)")
    event_type: str | None = Field(default=None, description="Normalized event type")

    @field_validator("timestamp", mode="before")
    @classmethod
    def parse_datetime(cls, v: Any) -> datetime:
        if isinstance(v, str):
            return datetime.fromisoformat(v)
        return v


class DetectionEvidence(BaseModel):
    """
    Evidence gathered from Sigma, Isolation Forest, CCM, and Confidence engines.
    """
    rule_match_ids: list[str] = Field(default_factory=list, description="Sigma rules matched")
    rule_derived_technique: str | None = Field(
        default=None, description="MITRE ATT&CK technique code derived from rule tags"
    )
    campaign_link_probability: float | None = Field(
        default=None, description="Precomputed campaign continuity probability"
    )
    transition_confidence: float | None = Field(
        default=None, description="Precomputed sequence transition confidence"
    )
    anomaly_score: float | None = Field(
        default=None, description="Raw Isolation Forest anomaly score"
    )
    confidence_score: float | None = Field(
        default=None, description="Confidence score from Confidence Engine"
    )
    ml_agreement: Literal["agrees", "disagrees", "rule_only", "anomaly_only", "ml_only"] = Field(
        ...,
        description="Agreement status between signature matches and ML predictions",
    )
    shap_top_features: list[dict[str, Any]] | None = Field(
        default=None,
        description="Top feature attributions from SHAP explainer",
    )


class HopEvidence(BaseModel):
    """
    Compilation of all source indicators (signature matches, ML predictions,
    re-joined SHAP explanatory attributions) for a single path hop.
    """

    event_id: str = Field(..., description="Unique event identifier")
    src_entity: str = Field(..., description="Source host/user")
    dst_entity: str | None = Field(default=None, description="Target host/user")
    timestamp: datetime = Field(..., description="Event timestamp (UTC timezone-aware)")
    rule_match_ids: list[str] = Field(default_factory=list, description="Sigma rules matched")
    rule_derived_technique: str | None = Field(
        default=None, description="MITRE ATT&CK technique code derived from rule tags"
    )
    campaign_link_probability: float | None = Field(
        default=None, description="Precomputed campaign continuity probability"
    )
    transition_confidence: float | None = Field(
        default=None, description="Precomputed sequence transition confidence"
    )
    anomaly_score: float | None = Field(
        default=None, description="Raw Isolation Forest anomaly score"
    )
    ml_agreement: Literal["agrees", "disagrees", "rule_only", "anomaly_only", "ml_only"] = Field(
        ...,
        description="Agreement status between signature matches and ML predictions",
    )
    shap_top_features: list[dict[str, Any]] | None = Field(
        default=None,
        description="Top feature attributions from SHAP explainer",
    )

    # Conceptual separation fields
    observed_event: ObservedEvent | None = Field(default=None, description="Observed event metadata")
    detection_evidence: DetectionEvidence | None = Field(default=None, description="Detection and analytics evidence")

    @field_validator("timestamp", mode="before")
    @classmethod
    def parse_datetime(cls, v: Any) -> datetime:
        if isinstance(v, str):
            return datetime.fromisoformat(v)
        return v


class EvidencePacket(BaseModel):
    """
    Analyst-ready bundle compiling a reconstructed lateral-movement chain with
    re-joined metrics, ATT&CK contexts, risk ratings, and deterministic narrative.
    """

    path_id: str = Field(..., description="Stable SHA-256 identifier of the AttackPath")
    hops: list[HopEvidence] = Field(..., description="Compiled hop evidence sequence")
    attack_techniques_observed: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Enriched MITRE ATT&CK techniques with name and tactic",
    )
    risk_score: float = Field(..., description="Compiled risk score (0 to 100)")
    risk_tier: Literal["low", "medium", "high", "critical"] = Field(
        ..., description="Risk tier classification based on risk score"
    )
    narrative: str = Field(..., description="Deterministic human-readable timeline narrative")
    entry_point: str = Field(..., description="Initial source entity of the path")
    terminal_point: str = Field(..., description="Final destination entity of the path")
    time_span_seconds: float = Field(..., description="Temporal duration of the path in seconds")
    route_rank: int | None = Field(default=None, description="APRPE Prioritized Route Rank")
    business_impact: str | None = Field(default=None, description="Calculated Business Impact Rating")
    reason_for_ranking: str | None = Field(default=None, description="Explainer reason why this route was prioritized")
