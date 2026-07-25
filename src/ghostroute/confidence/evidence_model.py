"""
GhostRoute — Evidence Model Schema
===================================
Defines the schema for structured Evidence Items evaluated by the PECM.
"""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict
from ghostroute.confidence.source_reliability import get_source_reliability


class EvidenceItem(BaseModel):
    """
    Represents a structured evidence signature associated with a route or session.
    """
    model_config = ConfigDict(extra="ignore")

    evidence_id: str = Field(..., description="Unique evidence ID")
    evidence_type: str = Field(..., description="Type of evidence (e.g. process_create, logon)")
    evidence_source: str = Field(..., description="Telemetry source provider (e.g. Sysmon, Zeek)")
    evidence_reliability: float = Field(default=0.80, ge=0.0, le=1.0, description="Telemetry source reliability weight")
    timestamp: datetime = Field(..., description="Timestamp of the associated log")
    affected_entity: str = Field(..., description="Host or user target account")
    associated_technique: str | None = Field(default=None, description="MITRE Technique ID if mapped")
    supporting_event_ids: list[str] = Field(default_factory=list, description="IDs of backing events")
    weight: float = Field(default=1.0, ge=0.0, description="Logical weight multiplier")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Local match confidence")
    explainability: str = Field(default="", description="Description of the evidence signal")

    @classmethod
    def build(
        cls,
        evidence_id: str,
        evidence_type: str,
        evidence_source: str,
        timestamp: datetime,
        affected_entity: str,
        associated_technique: str | None = None,
        supporting_event_ids: list[str] | None = None,
        weight: float = 1.0,
        confidence: float = 1.0,
        explainability: str = "",
    ) -> EvidenceItem:
        reliability = get_source_reliability(evidence_source)
        return cls(
            evidence_id=evidence_id,
            evidence_type=evidence_type,
            evidence_source=evidence_source,
            evidence_reliability=reliability,
            timestamp=timestamp,
            affected_entity=affected_entity,
            associated_technique=associated_technique,
            supporting_event_ids=supporting_event_ids or [],
            weight=weight,
            confidence=confidence,
            explainability=explainability,
        )
