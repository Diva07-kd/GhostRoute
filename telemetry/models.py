"""
GhostRoute — Telemetry Pydantic Models
=========================================
Immutable Pydantic models representing normalized telemetry, entities, correlation groups,
alert timelines, and evidence strengths.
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


class EntityReference(BaseModelConfig):
    """Represents a unified canonical entity reference key."""

    entity_type: str = Field(..., description="Entity classification (Host, Account, IP, Process, File)")
    identity: str = Field(..., description="Unique resolved identifier value")
    attributes: Dict[str, Any] = Field(default_factory=dict, description="Metadata key-value details")


class CanonicalTelemetry(BaseModelConfig):
    """
    Normalized, vendor-neutral Canonical Telemetry event.
    """

    id: str = Field(..., description="Unique event UUID")
    timestamp: str = Field(..., description="Event generation ISO timestamp")
    host: str = Field(..., description="Target hostname")
    user: Optional[str] = Field(default=None, description="Username active in session")
    
    # Process information
    process_name: Optional[str] = Field(default=None, description="Name of execution binary")
    process_path: Optional[str] = Field(default=None, description="Executable filepath")
    command_line: Optional[str] = Field(default=None, description="Raw command line expression")
    pid: Optional[int] = Field(default=None, description="Process identifier")
    ppid: Optional[int] = Field(default=None, description="Parent process identifier")
    parent_process_path: Optional[str] = Field(default=None, description="Parent process binary path")
    hash_value: Optional[str] = Field(default=None, description="File binary checksum hash value")

    # Network connections
    source_ip: Optional[str] = Field(default=None, description="Source IP address")
    dest_ip: Optional[str] = Field(default=None, description="Destination IP address")
    dest_port: Optional[int] = Field(default=None, description="Destination target port")
    protocol: Optional[str] = Field(default=None, description="Network communication protocol")

    # Mapping references
    ossem_fields: List[str] = Field(default_factory=list, description="Associated OSSEM schema keys")
    event_ids: List[str] = Field(default_factory=list, description="Original Event ID mappings")
    vendor_source: str = Field(..., description="Ingested vendor parser (sysmon, evtx, elastic, splunk, sentinel)")
    mapped_techniques: List[str] = Field(default_factory=list, description="Linked ATT&CK techniques")
    mapped_canonical_detection: Optional[str] = Field(default=None, description="Matched Canonical Detection UUID")


class TelemetryEvidence(BaseModelConfig):
    """Represents a packaged alert evidence unit."""

    telemetry_source: str = Field(..., description="Vendor telemetry identifier")
    timestamp: str = Field(..., description="Trigger timestamp")
    canonical_event_id: str = Field(..., description="Normalized event UUID")
    canonical_detection_id: Optional[str] = Field(default=None, description="Associated Canonical Detection ID")
    entities: List[EntityReference] = Field(default_factory=list, description="Resolved entities found in evidence")
    techniques: List[str] = Field(default_factory=list, description="Associated technique IDs")
    confidence: float = Field(default=50.0, description="Calculated correlation confidence (0 to 100)")


class CorrelationGroup(BaseModelConfig):
    """Represents a set of related normalized telemetry events grouped by common indicators."""

    id: str = Field(..., description="Correlation Group UUID")
    host: str = Field(..., description="Associated host")
    event_ids: List[str] = Field(default_factory=list, description="Chained Canonical Event UUIDs")
    entities: List[EntityReference] = Field(default_factory=list, description="Resolved entities active in group")
    techniques: List[str] = Field(default_factory=list, description="Consolidated ATT&CK techniques")
    confidence: float = Field(..., description="Calculated group confidence rating (0-100)")
    description: str = Field(..., description="Human-readable explanation of correlation chain")


class TimelineEvent(BaseModelConfig):
    """Chronologically sorted alert event details."""

    timestamp: str = Field(..., description="ISO 8601 timestamp")
    entity_name: str = Field(..., description="Associated entity standard name")
    action: str = Field(..., description="Activity category (process_created, network_connected, file_modified)")
    evidence_id: str = Field(..., description="Evidence reference key")
    detection_name: Optional[str] = Field(default=None, description="Triggered Canonical Detection name")
    techniques: List[str] = Field(default_factory=list, description="Linked ATT&CK techniques")
    vendor_source: str = Field(..., description="Vendor telemetry source provider")
