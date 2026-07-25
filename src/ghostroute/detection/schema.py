"""
GhostRoute — Detection Engine Schemas
=====================================
This module defines Pydantic v2 models representing the output contract of
the detection components (rules, anomaly score, technique prediction)
and the unified `DetectionResult` that gets produced per event.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class RuleMatch(BaseModel):
    """
    Represents a single Sigma rule match on a CanonicalEvent.
    """

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(description="Unique identifier for the matched Sigma rule.")
    rule_title: str = Field(description="Human-readable title of the matched rule.")
    attack_technique: str | None = Field(
        default=None,
        description="MITRE ATT&CK technique code (e.g. 'T1021.002') mapped from rule tags.",
    )
    event_id: str = Field(description="The event_id of the matching CanonicalEvent.")


class AnomalyScore(BaseModel):
    """
    Represents the output of the unsupervised Isolation Forest anomaly scorer.
    """

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(description="The event_id of the evaluated event.")
    raw_score: float = Field(
        description="Unsupervised anomaly score. Lower values indicate more anomalous events."
    )
    is_anomalous: bool = Field(
        description="True if the raw_score fell below the configurable anomaly threshold."
    )


class CampaignLinkPrediction(BaseModel):
    """
    Represents the output of the Campaign Continuity Model (CCM) prediction,
    including SHAP explanatory values for the top features.
    """

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(description="The event_id of the classified event.")
    predicted_class: str = Field(
        description="The predicted class: 'malicious' (campaign link) or 'benign'."
    )
    predicted_probability: float = Field(
        description="Model campaign continuity probability [0.0–1.0]."
    )
    shap_top_features: list[dict[str, Any]] = Field(
        description=(
            "List of top contributing features explaining the prediction. "
            "Each element should be a dict with keys: "
            "'feature_name' (str) and 'shap_value' (float), "
            "sorted by absolute SHAP value contribution descending (maximum of 3)."
        )
    )


class DetectionResult(BaseModel):
    """
    The unified detection output for a single ingested event.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    event_id: str = Field(description="Join key back to the CanonicalEvent.")
    timestamp: datetime = Field(description="Passthrough event timestamp.")
    src_entity: str = Field(description="Passthrough actor entity.")
    dst_entity: str | None = Field(default=None, description="Passthrough destination entity.")
    rule_matches: list[RuleMatch] = Field(
        default_factory=list,
        description="List of rules matched against this event.",
    )
    anomaly_score: AnomalyScore = Field(
        description="The Isolation Forest anomaly evaluation result."
    )
    campaign_link_prediction: CampaignLinkPrediction | None = Field(
        default=None,
        validation_alias="technique_prediction",
        description=(
            "The Campaign Continuity prediction result."
        ),
    )
    campaign_link_probability: float | None = Field(
        default=None,
        description="Precomputed campaign continuity probability from CCM."
    )
    is_flagged: bool = Field(
        description=(
            "True if this event is flagged for follow-up (i.e. has rule matches "
            "or is_anomalous=True)."
        )
    )

    # ---- New fields from the enhanced detection engine ----
    confidence_score: float = Field(
        default=0.0,
        description=(
            "Weighted confidence score [0.0–1.0] from the ConfidenceEngine. "
            "Aggregates Sigma, AutoEncoder, IsolationForest, LightGBM, "
            "ThreatIntel, and UEBA signals."
        ),
    )
    autoencoder_score: float | None = Field(
        default=None,
        description="AutoEncoder reconstruction error (normalized). Higher = more anomalous.",
    )
    ueba_score: float | None = Field(
        default=None,
        description="UEBA behavioral deviation score [0.0–1.0].",
    )
    threat_intel_score: float | None = Field(
        default=None,
        description="Threat intelligence IOC match score [0.0–1.0].",
    )
    severity: str | None = Field(
        default=None,
        description="Predicted event severity: LOW, MEDIUM, HIGH, or CRITICAL.",
    )
    kill_chain_stage: str | None = Field(
        default=None,
        description=(
            "Predicted Cyber Kill Chain stage: "
            "Reconnaissance, Initial Access, Execution, Persistence, "
            "Privilege Escalation, Defense Evasion, Lateral Movement, Exfiltration, "
            "or Unknown."
        ),
    )

    def to_jsonl_line(self) -> str:
        """Serialise to a single JSON line."""
        return self.model_dump_json()

    @classmethod
    def from_jsonl_line(cls, line: str) -> DetectionResult:
        """Deserialise from a single JSON line."""
        return cls.model_validate_json(line)
