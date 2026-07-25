"""
GhostRoute — Elastic Rule Pydantic Models
===========================================
Strongly typed models representing Elastic detection rules, threats, KQL/EQL queries, and tags.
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


class ElasticReference(BaseModelConfig):
    """Represents an external url reference."""

    url: str = Field(..., description="Target reference URL link")


class ElasticTactic(BaseModelConfig):
    """Represents ATT&CK Tactic info in Elastic rules."""

    id: str = Field(..., description="Tactic standard ID (e.g. TA0002)")
    name: str = Field(..., description="Tactic name (e.g. Execution)")
    reference: Optional[str] = Field(default=None, description="Tactic reference URL")


class ElasticTechnique(BaseModelConfig):
    """Represents ATT&CK Technique details in Elastic rules."""

    id: str = Field(..., description="Technique ID (e.g. T1059)")
    name: str = Field(..., description="Technique name")
    reference: Optional[str] = Field(default=None, description="Technique reference URL")
    subtechniques: List[str] = Field(default_factory=list, description="Subtechnique ID list")


class ElasticThreat(BaseModelConfig):
    """Represents an ATT&CK mapping threat block inside Elastic rules."""

    framework: str = Field(default="MITRE ATT&CK", description="Threat framework name")
    tactic: ElasticTactic = Field(..., description="Mapped Tactic info")
    techniques: List[ElasticTechnique] = Field(default_factory=list, description="Mapped techniques list")


class ElasticQuery(BaseModelConfig):
    """Represents query execution payload details."""

    query: str = Field(..., description="Raw query payload string")
    language: str = Field(..., description="Query language type (eql, kql, esql)")


class ElasticRule(BaseModelConfig):
    """
    Normalized, immutable Elastic detection rule model.
    """

    id: str = Field(..., description="Globally unique identifier (UUID)")
    name: str = Field(..., description="Human-readable rule name")
    description: str = Field(..., description="Overview explaining the rule alert context")
    version: int = Field(default=1, description="Rule version counter")
    revision: int = Field(default=1, description="Rule revision counter")
    created: Optional[str] = Field(default=None, description="Creation timestamp")
    updated: Optional[str] = Field(default=None, description="Last update timestamp")
    author: List[str] = Field(default_factory=list, description="List of rule authors")
    license: Optional[str] = Field(default=None, description="Licensing metadata")
    severity: str = Field(default="medium", description="Alert severity level (low, medium, high, critical)")
    risk_score: int = Field(default=47, description="Elastic risk rating (0 to 100)")
    rule_type: str = Field(..., description="Rule engine type (query, eql, threshold, machine_learning)")
    query: ElasticQuery = Field(..., description="Language-specific detection query")
    status: str = Field(default="experimental", description="Rule state (stable, test, experimental, deprecated)")
    tags: List[str] = Field(default_factory=list, description="Raw tag strings")
    references: List[str] = Field(default_factory=list, description="External reference resources")
    false_positives: List[str] = Field(default_factory=list, description="Benign false positive events list")
    investigation_guide: Optional[str] = Field(default=None, description="Investigation runbook guide markup text")
    
    # Logs and scope
    index_patterns: List[str] = Field(default_factory=list, description="Target Elasticsearch index patterns")
    required_fields: List[str] = Field(default_factory=list, description="Required telemetry fields in the log events")
    
    # ATT&CK taxonomy
    threats: List[ElasticThreat] = Field(default_factory=list, description="MITRE ATT&CK threat block mappings")
    attack_techniques: List[str] = Field(default_factory=list, description="Flattened Technique ID list")
    attack_tactics: List[str] = Field(default_factory=list, description="Flattened Tactic names list")
