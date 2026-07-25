"""
GhostRoute — Microsoft Sentinel Pydantic Models
=================================================
Strongly typed models representing Sentinel rules, entities, and KQL queries.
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


class SentinelReference(BaseModelConfig):
    """Represents an external url reference."""

    url: str = Field(..., description="Target reference URL link")


class SentinelTactic(BaseModelConfig):
    """Represents ATT&CK Tactic info in Sentinel rules."""

    id: Optional[str] = Field(default=None, description="Tactic ID (e.g. TA0002)")
    name: str = Field(..., description="Tactic name (e.g. Execution)")


class SentinelTechnique(BaseModelConfig):
    """Represents ATT&CK Technique details in Sentinel rules."""

    id: str = Field(..., description="Technique ID (e.g. T1059)")
    name: Optional[str] = Field(default=None, description="Technique name")


class SentinelEntity(BaseModelConfig):
    """Represents a mapped Sentinel entity (Host, Account, IP, File)."""

    entity_type: str = Field(..., description="Entity type classification (Account, Host, IP, File, Process)")
    field_mappings: Dict[str, str] = Field(default_factory=dict, description="KQL output columns mapped to entity fields")


class SentinelQuery(BaseModelConfig):
    """Represents query execution details."""

    query: str = Field(..., description="Raw KQL query string")
    query_frequency: Optional[str] = Field(default=None, description="Scheduled rule frequency")
    query_period: Optional[str] = Field(default=None, description="Scheduled query evaluation window")


class SentinelRule(BaseModelConfig):
    """
    Normalized, immutable Microsoft Sentinel detection rule model.
    """

    id: str = Field(..., description="Globally unique identifier (UUID)")
    name: str = Field(..., description="Human-readable rule name")
    description: str = Field(..., description="Overview explaining the rule alert context")
    version: int = Field(default=1, description="Rule version counter")
    author: Optional[str] = Field(default=None, description="Rule author name")
    created: Optional[str] = Field(default=None, description="Creation timestamp")
    updated: Optional[str] = Field(default=None, description="Last update timestamp")
    license: Optional[str] = Field(default=None, description="Licensing metadata")
    severity: str = Field(default="medium", description="Alert severity level (low, medium, high, informational)")
    alert_name: Optional[str] = Field(default=None, description="Alert display name pattern")
    rule_type: str = Field(default="Scheduled", description="Sentinel rule engine type (Scheduled, NRT, Hunting)")
    query: SentinelQuery = Field(..., description="KQL query and scheduling bounds")
    status: str = Field(default="experimental", description="Rule lifecycle state (stable, experimental, deprecated)")
    
    # Logs and scope
    required_connectors: List[str] = Field(default_factory=list, description="Required data connector IDs")
    references: List[str] = Field(default_factory=list, description="External reference resources")
    tags: List[str] = Field(default_factory=list, description="Raw tag strings")
    false_positives: List[str] = Field(default_factory=list, description="Benign false positive events list")
    investigation_guide: Optional[str] = Field(default=None, description="Investigation runbook guide markup text")
    
    # ATT&CK taxonomy
    attack_techniques: List[str] = Field(default_factory=list, description="Linked Technique IDs (e.g. T1059)")
    attack_tactics: List[str] = Field(default_factory=list, description="Linked Tactic names (e.g. Execution)")
    
    # Entity mappings
    entity_mappings: List[SentinelEntity] = Field(default_factory=list, description="Sentinel entity mapping definitions")
