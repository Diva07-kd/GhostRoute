"""
GhostRoute — Threat Intelligence & IOC Enrichment Pydantic Models
===================================================================
Immutable Pydantic models representing threat indicators, threat actors,
campaigns, malware families, reputation scores, risk profiles, STIX/TAXII links,
and enrichment statistics.
"""

from __future__ import annotations

import uuid
from datetime import datetime, UTC
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class BaseModelConfig(BaseModel):
    """Enforces immutability for all configurations."""

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class ThreatIndicator(BaseModelConfig):
    """
    Normalized, vendor-neutral Canonical Threat Indicator (IOC).
    """

    id: str = Field(..., description="Unique indicator ID (e.g. indicator--<uuid>)")
    ioc_type: str = Field(..., description="IOC Type (IPv4, IPv6, Domain, URL, Hash, Mutex, Registry, Service, etc.)")
    ioc_value: str = Field(..., description="Target indicator value expression")
    confidence: float = Field(default=50.0, description="Confidence level (0 to 100)")
    risk_score: float = Field(default=0.0, description="Calculated risk score (0 to 100)")
    source_providers: List[str] = Field(default_factory=list, description="Source feeds/providers reporting the IOC")
    
    # Freshness / Timing
    first_seen: Optional[str] = Field(default=None, description="ISO generation timestamp")
    last_seen: Optional[str] = Field(default=None, description="ISO last seen timestamp")
    last_updated: Optional[str] = Field(default=None, description="ISO update timestamp")
    expires: Optional[str] = Field(default=None, description="Expiration ISO timestamp")
    ttl: Optional[int] = Field(default=None, description="Time to live in seconds")
    
    # Metadata & Provenance
    tags: List[str] = Field(default_factory=list, description="Categorization tags")
    original_id: Optional[str] = Field(default=None, description="External feed identifier")
    feed_version: Optional[str] = Field(default=None, description="Provider feed version details")
    retrieved_time: str = Field(default_factory=lambda: datetime.now(UTC).isoformat(), description="Retrieval UTC timestamp")
    license: Optional[str] = Field(default=None, description="Feed licensing terms")
    
    # Contextual links
    related_techniques: List[str] = Field(default_factory=list, description="ATT&CK technique references")
    related_malware: List[str] = Field(default_factory=list, description="Malware families using this IOC")
    related_actors: List[str] = Field(default_factory=list, description="Threat actors utilizing this IOC")
    related_campaigns: List[str] = Field(default_factory=list, description="Campaigns linked to this IOC")


class ThreatActor(BaseModelConfig):
    """Represents a Threat Actor (APT group, criminal syndicate)."""

    id: str = Field(..., description="Unique threat actor ID (e.g. threat-actor--<uuid>)")
    name: str = Field(..., description="Threat actor canonical name")
    description: Optional[str] = Field(default=None, description="Detailed profile description")
    aliases: List[str] = Field(default_factory=list, description="Common aliases (e.g., APT29, Cozy Bear)")
    techniques: List[str] = Field(default_factory=list, description="Associated ATT&CK technique IDs")
    first_seen: Optional[str] = Field(default=None, description="ISO timestamp first active")
    last_seen: Optional[str] = Field(default=None, description="ISO timestamp last active")


class Campaign(BaseModelConfig):
    """Represents a Threat Campaign."""

    id: str = Field(..., description="Unique campaign ID (e.g. campaign--<uuid>)")
    name: str = Field(..., description="Campaign canonical name")
    description: Optional[str] = Field(default=None, description="Detailed operations description")
    aliases: List[str] = Field(default_factory=list, description="Known operational names")
    techniques: List[str] = Field(default_factory=list, description="Associated ATT&CK technique IDs")
    first_seen: Optional[str] = Field(default=None, description="ISO timestamp campaign start")
    last_seen: Optional[str] = Field(default=None, description="ISO timestamp campaign end")


class MalwareFamily(BaseModelConfig):
    """Represents a Malware Family profile."""

    id: str = Field(..., description="Unique malware ID (e.g. malware--<uuid>)")
    name: str = Field(..., description="Malware family canonical name")
    description: Optional[str] = Field(default=None, description="Functional capabilities summary")
    aliases: List[str] = Field(default_factory=list, description="Known malware aliases (e.g., Sunsburst, Solorigate)")
    techniques: List[str] = Field(default_factory=list, description="Associated ATT&CK technique IDs")


class ReputationScore(BaseModelConfig):
    """Individual feed lookup reputation metrics."""

    provider: str = Field(..., description="Threat feed identifier")
    score: float = Field(..., description="Reputation rating (0 to 100, higher = more malicious)")
    confidence: float = Field(..., description="Confidence scale (0 to 100)")
    raw_response: Dict[str, Any] = Field(default_factory=dict, description="Verbatim response dictionary")
    retrieved_time: str = Field(default_factory=lambda: datetime.now(UTC).isoformat(), description="Retrieval UTC timestamp")


class RiskProfile(BaseModelConfig):
    """Aggregated risk score and context for an observed entity."""

    entity_id: str = Field(..., description="Standardized entity identifier")
    entity_type: str = Field(..., description="Type of entity (Host, Account, IP, Domain, Hash, etc.)")
    overall_risk: float = Field(default=0.0, description="Weighted risk score (0 to 100)")
    indicators: List[ThreatIndicator] = Field(default_factory=list, description="Matching canonical threat indicators")
    reputations: List[ReputationScore] = Field(default_factory=list, description="Associated provider reputation lookups")
    threat_actors: List[ThreatActor] = Field(default_factory=list, description="Attributed threat actors")
    campaigns: List[Campaign] = Field(default_factory=list, description="Attributed campaigns")
    malware: List[MalwareFamily] = Field(default_factory=list, description="Attributed malware families")


class IOCRelationship(BaseModelConfig):
    """Unified relationship link between CTI elements (matches STIX SRO)."""

    id: str = Field(default_factory=lambda: f"relationship--{uuid.uuid4()}", description="Relationship ID")
    source_ref: str = Field(..., description="STIX reference ID of source")
    target_ref: str = Field(..., description="STIX reference ID of target")
    relationship_type: str = Field(..., description="Type of relationship (e.g., indicates, uses, attributed-to)")
    description: Optional[str] = Field(default=None, description="Detailed relationship description")


class ThreatEvidence(BaseModelConfig):
    """Links observed telemetry/detections back to threat intelligence indicators."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), description="Evidence UUID")
    indicator_id: str = Field(..., description="ThreatIndicator identifier")
    entity_id: str = Field(..., description="Entity reference")
    evidence_type: str = Field(..., description="Category (telemetry, detection)")
    timestamp: str = Field(..., description="Observation timestamp")
    details: Dict[str, Any] = Field(default_factory=dict, description="Metadata linking event details")


class ThreatIntelRecord(BaseModelConfig):
    """Complete aggregated intelligence profile for a target IOC value."""

    indicator: ThreatIndicator
    reputations: List[ReputationScore] = Field(default_factory=list)
    relationships: List[IOCRelationship] = Field(default_factory=list)


class EnrichmentStatistics(BaseModelConfig):
    """Aggregated coverage count metrics and risk spread details."""

    indicators_loaded: int = Field(default=0)
    threat_actors: int = Field(default=0)
    campaigns: int = Field(default=0)
    malware_families: int = Field(default=0)
    matched_iocs: int = Field(default=0)
    unmatched_iocs: int = Field(default=0)
    provider_distribution: Dict[str, int] = Field(default_factory=dict)
    attack_coverage: List[str] = Field(default_factory=list)
    risk_distribution: Dict[str, int] = Field(default_factory=dict)
    confidence_distribution: Dict[str, int] = Field(default_factory=dict)
