"""
GhostRoute — SigmaHQ Pydantic Models
======================================
Strongly typed models representing Sigma rules, logsources, detections, and tags.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field


class BaseModelConfig(BaseModel):
    """Enforces immutability for all configurations."""

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class SigmaLogSource(BaseModelConfig):
    """Represents target logsource requirements (category, product, service)."""

    category: Optional[str] = Field(default=None, description="Generic log source category (e.g. process_creation)")
    product: Optional[str] = Field(default=None, description="Log product name (e.g. windows)")
    service: Optional[str] = Field(default=None, description="Specific service source (e.g. sysmon)")


class SigmaSelection(BaseModelConfig):
    """Represents a criteria mapping dictionary inside a detection section."""

    field_mappings: Dict[str, Union[str, int, List[Union[str, int]]]] = Field(
        default_factory=dict,
        description="Field names mapping to matching values or modifiers"
    )


class SigmaDetection(BaseModelConfig):
    """Represents the raw detection logical properties of a Sigma rule."""

    selections: Dict[str, Any] = Field(
        default_factory=dict,
        description="Named selection criteria dictionaries"
    )
    condition: str = Field(..., description="Logical matching expression (e.g. 'selection1 or selection2')")


class SigmaTag(BaseModelConfig):
    """Represents a standard tag classification (e.g. attack.t1059.001)."""

    name: str = Field(..., description="Raw tag name")
    type: str = Field(..., description="Tag prefix type classification (e.g. attack, technique)")


class SigmaReference(BaseModelConfig):
    """Represents an external url reference."""

    url: str = Field(..., description="Target reference URL link")


class SigmaRule(BaseModelConfig):
    """
    Normalized, immutable Sigma rule model.
    """

    id: str = Field(..., description="Globally unique identifier (UUID)")
    title: str = Field(..., description="Human-readable title describing the rule behavior")
    status: str = Field(default="experimental", description="Rule lifecycle state (stable, test, experimental)")
    description: str = Field(..., description="Brief overview explaining what the rule alerts on")
    author: Optional[str] = Field(default=None, description="Name of the rule author")
    date: Optional[str] = Field(default=None, description="Initial creation date")
    modified: Optional[str] = Field(default=None, description="Last modification date")
    level: str = Field(default="medium", description="Alert severity level (informational, low, medium, high, critical)")
    logsource: SigmaLogSource = Field(..., description="Target log telemetry requirements")
    detection: SigmaDetection = Field(..., description="Log matching logical structures")
    falsepositives: List[str] = Field(default_factory=list, description="Common administrative false positives")
    references: List[str] = Field(default_factory=list, description="Reference resources or analytical writeups")
    tags: List[str] = Field(default_factory=list, description="Raw tag strings")
    
    # Taxonomic linkages
    attack_techniques: List[str] = Field(default_factory=list, description="Linked ATT&CK Technique IDs (e.g. T1105)")
    attack_tactics: List[str] = Field(default_factory=list, description="Linked ATT&CK Tactics (e.g. Defense Evasion)")
