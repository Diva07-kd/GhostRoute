"""
GhostRoute — Rule Fusion Pydantic Models
===========================================
Immutable Pydantic models representing canonical detections, source alerts,
evidence profiles, conflict resolutions, and confidence metrics.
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


class DetectionSource(BaseModelConfig):
    """Represents a vendor rule source mapping."""

    vendor: str = Field(..., description="Vendor source name (e.g. sigma, elastic, splunk, sentinel)")
    rule_id: str = Field(..., description="Original rule identifier")
    rule_name: str = Field(..., description="Original rule title name")
    severity: str = Field(..., description="Original rule severity level")
    confidence: float = Field(default=50.0, description="Original rule confidence rating (0-100)")


class TelemetryProfile(BaseModelConfig):
    """Represents required log telemetry profiles."""

    sources: List[str] = Field(default_factory=list, description="Target log sources (sysmon, SecurityEvent)")
    event_ids: List[str] = Field(default_factory=list, description="Target Event IDs")
    ossem_fields: List[str] = Field(default_factory=list, description="Target OSSEM fields")
    lolbas_binaries: List[str] = Field(default_factory=list, description="Target LOLBAS binaries abused")


class ConfidenceScore(BaseModelConfig):
    """Calculated fusion confidence and similarity metrics."""

    overall_score: float = Field(..., description="Overall calculated correlation confidence (0 to 100)")
    technique_similarity: float = Field(..., description="Overlap rating on ATT&CK techniques")
    telemetry_similarity: float = Field(..., description="Overlap rating on Windows Events / OSSEM fields")
    entity_similarity: float = Field(..., description="Overlap rating on target entities")
    behavior_similarity: float = Field(..., description="Overlap rating on detection behaviors")
    explanation: str = Field(..., description="Natural language explanation of the fusion decision")


class CanonicalDetection(BaseModelConfig):
    """
    Unified vendor-neutral Canonical Detection object.
    Consolidates metadata and telemetry from multiple SIEM and endpoint rule definitions.
    """

    id: str = Field(..., description="Canonical Unique ID (UUID)")
    name: str = Field(..., description="Canonical standard name")
    description: str = Field(..., description="Consolidated description summary")
    behavior_category: str = Field(..., description="Behavior category classification (e.g. proxy_execution, credential_access)")
    detection_intent: str = Field(..., description="Specific detection objective (e.g. detect_lolbin_abuse)")
    
    # Unified Taxonomies
    attack_techniques: List[str] = Field(default_factory=list, description="ATT&CK Technique IDs")
    attack_tactics: List[str] = Field(default_factory=list, description="ATT&CK Tactic names")
    entities: List[str] = Field(default_factory=list, description="Target entity types (Account, Host, IP, File)")
    
    # Telemetry and signatures
    telemetry: TelemetryProfile = Field(..., description="Consolidated telemetry signature profiles")
    
    # Evidence Rules Mapping
    sources: List[DetectionSource] = Field(default_factory=list, description="Correlating source rules")
    
    # Metrics
    severity: str = Field(default="medium", description="Unified conflict-resolved severity level")
    confidence: ConfidenceScore = Field(..., description="Computed correlation similarity metrics")
