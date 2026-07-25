"""
GhostRoute — Enterprise Detection Content Pydantic Models
"""

from __future__ import annotations

from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field


class DetectionVersion(BaseModel):
    version: str
    release_date: Optional[str] = None
    bundle_hash: Optional[str] = None


class CanonicalRule(BaseModel):
    id: str
    title: str
    description: str
    author: Optional[str] = None
    provider: str
    version: str
    status: str
    severity: str
    level: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    platforms: List[str] = Field(default_factory=list)
    log_sources: List[str] = Field(default_factory=list)
    detection_logic: str
    conditions: List[str] = Field(default_factory=list)
    false_positives: List[str] = Field(default_factory=list)
    fields: List[str] = Field(default_factory=list)
    data_sources: List[str] = Field(default_factory=list)
    data_components: List[str] = Field(default_factory=list)
    required_telemetry: List[str] = Field(default_factory=list)
    dependencies: List[str] = Field(default_factory=list)
    related_rules: List[str] = Field(default_factory=list)
    rule_hash: str
    
    # Quality & Correlation enrichment fields
    quality_score: float = 0.0
    correlation_id: Optional[str] = None


class DetectionBundle(BaseModel):
    version: DetectionVersion
    rules: Dict[str, CanonicalRule] = Field(default_factory=dict)
