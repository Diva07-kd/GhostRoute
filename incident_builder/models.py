"""
GhostRoute — Incident & Case Management Models
===============================================
Immutable Pydantic models for investigating incidents, tracking affected assets,
analyzing blast radius, and reporting remediation plans.
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class BaseModelConfig(BaseModel):
    """Enforces immutability for all configurations."""

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class AffectedAsset(BaseModelConfig):
    """Represents a compromised host, user, network segment, or database."""

    asset_id: str = Field(..., description="Unique asset identifier")
    asset_type: str = Field(..., description="Asset type classification (Host, User, Service, Domain, Network Segment)")
    name: str = Field(..., description="Asset identity label name")
    criticality: str = Field(default="medium", description="Business criticality tier (critical, high, medium, low)")
    properties: Dict[str, Any] = Field(default_factory=dict)


class ContainmentRecommendation(BaseModelConfig):
    """Actionable containment directive to isolate threats."""

    action_id: str = Field(default_factory=lambda: f"contain--{uuid.uuid4()}", description="Action UUID key")
    action_type: str = Field(..., description="Action category (isolate_host, disable_user, reset_password, kill_process, block_ip, block_domain, disable_service)")
    target: str = Field(..., description="Target node identifier or value")
    description: str = Field(..., description="Human-readable execution steps")
    priority: str = Field(default="high", description="Execution priority (immediate, high, medium)")


class RemediationRecommendation(BaseModelConfig):
    """Actionable remediation directive to recover systems."""

    action_id: str = Field(default_factory=lambda: f"remedi--{uuid.uuid4()}", description="Remediation action UUID")
    action_type: str = Field(..., description="Remediation category (patch, rotate_credential, registry_cleanup, persistence_removal, malware_removal, service_restoration, recovery_steps)")
    target: str = Field(..., description="Target configuration or asset")
    description: str = Field(..., description="Long-term repair instructions")
    priority: str = Field(default="medium", description="Priority ranking")


class IncidentTimelineEvent(BaseModelConfig):
    """Individual chronological event record in investigation timeline."""

    timestamp: str = Field(..., description="ISO 8601 timestamp string")
    event_id: str = Field(..., description="Associated event unique key")
    description: str = Field(..., description="Chronological event summary text")
    associated_nodes: List[str] = Field(default_factory=list, description="IDs of linked graph nodes")


class EvidenceItem(BaseModelConfig):
    """Consolidated alert evidence packaging."""

    evidence_id: str = Field(..., description="Evidence reference key")
    source: str = Field(..., description="Evidence origin telemetry source (e.g. Sysmon, Sigma)")
    confidence: float = Field(default=50.0, description="Evidence confidence rating (0 to 100)")
    description: str = Field(..., description="Observed indicator details description")
    properties: Dict[str, Any] = Field(default_factory=dict)


class RootCauseAnalysis(BaseModelConfig):
    """RCA mapping identifying first point of entry."""

    initial_access_vector: str = Field(..., description="Inferred technique category (e.g., T1566 Phishing, T1190 External Exploit)")
    first_malicious_process: str = Field(..., description="Process name that executed first malicious code")
    first_compromised_user: str = Field(..., description="User session that initiated intrusion")
    first_compromised_host: str = Field(..., description="Host on which compromise occurred first")
    first_detection: str = Field(..., description="First rule/alert triggered")
    supporting_evidence: List[str] = Field(default_factory=list, description="IDs of supporting evidence items")
    confidence_score: float = Field(default=50.0, description="Logical RCA certainty rating (0 to 100)")


class BlastRadius(BaseModelConfig):
    """Intrusion impact scoping assessment across environment variables."""

    affected_hosts: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    affected_credentials: List[str] = Field(default_factory=list)
    affected_services: List[str] = Field(default_factory=list)
    affected_domains: List[str] = Field(default_factory=list)
    affected_network_segments: List[str] = Field(default_factory=list)
    affected_assets: List[AffectedAsset] = Field(default_factory=list)


class Incident(BaseModelConfig):
    """Consolidated Incident compilation."""

    incident_id: str = Field(default_factory=lambda: f"incident--{uuid.uuid4()}", description="Incident STIX ID key")
    title: str = Field(..., description="Intrusion name classification summary")
    severity: str = Field(default="medium", description="Calculated severity (critical, high, medium, low)")
    priority: str = Field(default="medium", description="Priority (immediate, high, medium, low)")
    status: str = Field(default="new", description="Incident state (new, in_progress, resolved, closed)")
    start_time: str = Field(..., description="First observed event timestamp")
    end_time: str = Field(..., description="Last observed event timestamp")
    root_cause: RootCauseAnalysis = Field(...)
    blast_radius: BlastRadius = Field(...)
    threat_actors: List[str] = Field(default_factory=list)
    campaigns: List[str] = Field(default_factory=list)
    malware_families: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    evidence: List[EvidenceItem] = Field(default_factory=list)
    timeline: List[IncidentTimelineEvent] = Field(default_factory=list)
    attack_chains: List[Dict[str, Any]] = Field(default_factory=list, description="JSON serialized attack chains representation")
    risk_score: float = Field(default=0.0, description="Composite risk index rating (0 to 100)")
    confidence: float = Field(default=50.0, description="Overall confidence rating (0 to 100)")
    containment_recommendations: List[ContainmentRecommendation] = Field(default_factory=list)
    remediation_recommendations: List[RemediationRecommendation] = Field(default_factory=list)


class IncidentCase(BaseModelConfig):
    """Analysts case wrapper file storing notes and history logs."""

    case_id: str = Field(default_factory=lambda: f"case--{uuid.uuid4()}")
    incident: Incident = Field(...)
    assigned_analyst: Optional[str] = Field(default=None, description="Investigator username assigned")
    notes: List[str] = Field(default_factory=list, description="Investigation analysts notes list")
    history: List[str] = Field(default_factory=list, description="Intrusion investigation update log entries")
