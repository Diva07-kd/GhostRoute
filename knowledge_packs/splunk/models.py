"""
GhostRoute — Splunk Security Content Pydantic Models
======================================================
Strongly typed models representing Splunk rules, Analytic Stories, risk scores, and SPL queries.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class BaseModelConfig(BaseModel):
    """Enforces immutability for all configurations."""

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class SplunkReference(BaseModelConfig):
    """Represents an external url reference."""

    url: str = Field(..., description="Target reference URL link")


class SplunkTactic(BaseModelConfig):
    """Represents ATT&CK Tactic info in Splunk rules."""

    id: str = Field(..., description="Tactic standard ID (e.g. TA0002)")
    name: str = Field(..., description="Tactic name (e.g. Execution)")


class SplunkTechnique(BaseModelConfig):
    """Represents ATT&CK Technique details in Splunk rules."""

    id: str = Field(..., description="Technique ID (e.g. T1059)")
    name: str = Field(..., description="Technique name")


class SplunkRisk(BaseModelConfig):
    """Represents risk and asset score details."""

    risk_score: int = Field(default=47, description="Splunk calculated risk score (0-100)")
    impact: int = Field(default=50, description="Calculation impact weight (0-100)")
    confidence: int = Field(default=50, description="Calculation confidence score (0-100)")


class SplunkSearch(BaseModelConfig):
    """Represents Splunk SPL query execution details."""

    query: str = Field(..., description="Raw SPL search string")
    earliest_time: Optional[str] = Field(default=None, description="Earliest query bound")
    latest_time: Optional[str] = Field(default=None, description="Latest query bound")


class SplunkStory(BaseModelConfig):
    """
    Represents a Splunk Analytic Story metadata descriptor.
    Analytic Stories group related detection rules together to solve complex tracking use cases.
    """

    name: str = Field(..., description="Analytic Story title name")
    description: str = Field(..., description="Analytic Story overview explanation")
    category: List[str] = Field(default_factory=list, description="Story category classifications")
    references: List[str] = Field(default_factory=list, description="Analytic Story references")
    detection_names: List[str] = Field(default_factory=list, description="Rules mapped inside this story")


class SplunkRule(BaseModelConfig):
    """
    Normalized, immutable Splunk detection rule model.
    """

    id: str = Field(..., description="Globally unique identifier (UUID)")
    name: str = Field(..., description="Human-readable rule name")
    description: str = Field(..., description="Overview explaining the rule alert context")
    author: str = Field(..., description="Name of the rule author")
    version: int = Field(default=1, description="Rule version counter")
    created: Optional[str] = Field(default=None, description="Creation date timestamp")
    updated: Optional[str] = Field(default=None, description="Last update timestamp")
    license: Optional[str] = Field(default=None, description="Licensing metadata")
    status: str = Field(default="experimental", description="Rule lifecycle state (stable, test, experimental, deprecated)")
    severity: str = Field(default="medium", description="Alert severity level (low, medium, high, critical)")
    risk: SplunkRisk = Field(..., description="Calculated risk, impact, and confidence rating")
    search: SplunkSearch = Field(..., description="SPL query script parameters")
    stories: List[str] = Field(default_factory=list, description="Linked Analytic Story names")
    references: List[str] = Field(default_factory=list, description="External reference resources")
    tags: List[str] = Field(default_factory=list, description="Raw tag strings")
    false_positives: List[str] = Field(default_factory=list, description="Benign false positive events list")
    investigation_guide: Optional[str] = Field(default=None, description="Investigation runbook guide markup text")
    
    # Logs and scope
    data_models: List[str] = Field(default_factory=list, description="Target Splunk Common Information Model (CIM) data models")
    required_fields: List[str] = Field(default_factory=list, description="Required telemetry fields in the log events")
    
    # ATT&CK taxonomy
    attack_techniques: List[str] = Field(default_factory=list, description="Linked Technique IDs (e.g. T1059)")
    attack_tactics: List[str] = Field(default_factory=list, description="Linked Tactic names (e.g. Execution)")
