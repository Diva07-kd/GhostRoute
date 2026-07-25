"""
GhostRoute — MITRE ATT&CK Normalized Pydantic Models
======================================================
Strongly typed, immutable Pydantic schemas for representing normalized
MITRE ATT&CK STIX 2.1 entities.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AttackObject(BaseModel):
    """Base model for all parsed MITRE ATT&CK objects."""

    id: str = Field(..., description="The STIX ID of the object (e.g. attack-pattern--...)")
    type: str = Field(..., description="The STIX object type")
    name: str = Field(..., description="The name of the object")
    description: Optional[str] = Field(default=None, description="Detailed description")
    created: str = Field(..., description="Creation timestamp")
    modified: str = Field(..., description="Last modified timestamp")
    x_mitre_version: Optional[str] = Field(default=None, description="The MITRE ATT&CK object version")
    x_mitre_deprecated: bool = Field(default=False, description="Whether the object is deprecated")
    x_mitre_domains: List[str] = Field(default_factory=list, description="ATT&CK domains (e.g. enterprise-attack)")
    external_references: List[Dict[str, Any]] = Field(default_factory=list, description="External references")

    @property
    def attack_id(self) -> Optional[str]:
        """Extract the MITRE ATT&CK ID (e.g. T1558.003) from external references."""
        for ref in self.external_references:
            if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
                return ref.get("external_id")
        return None

    @property
    def url(self) -> Optional[str]:
        """Extract the official MITRE ATT&CK URL from external references."""
        for ref in self.external_references:
            if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
                return ref.get("url")
        return None


class Tactic(AttackObject):
    """Normalized MITRE ATT&CK Tactic (e.g. TA0006 - Credential Access)."""

    x_mitre_shortname: str = Field(..., description="Shortname slug of the tactic (e.g. credential-access)")


class AttackPattern(AttackObject):
    """Normalized MITRE ATT&CK Technique or Sub-technique (e.g. T1558.003)."""

    x_mitre_platforms: List[str] = Field(default_factory=list, description="Supported target platforms")
    x_mitre_detection: Optional[str] = Field(default=None, description="Detection guidance text")
    x_mitre_data_sources: List[str] = Field(default_factory=list, description="Data sources targeting this technique")
    kill_chain_phases: List[Dict[str, str]] = Field(default_factory=list, description="Tactic phase associations")

    @property
    def is_subtechnique(self) -> bool:
        """Determines if this is a sub-technique based on its ATT&CK ID format."""
        aid = self.attack_id
        return aid is not None and "." in aid

    @property
    def parent_technique_id(self) -> Optional[str]:
        """Returns parent technique ID if this is a sub-technique."""
        aid = self.attack_id
        if aid and "." in aid:
            return aid.split(".")[0]
        return None


class Software(AttackObject):
    """Normalized Software object (e.g. Malware, Tools, Utilities)."""

    x_mitre_aliases: List[str] = Field(default_factory=list, description="Alternative names / aliases")
    x_mitre_platforms: List[str] = Field(default_factory=list, description="Supported target platforms")


class Group(AttackObject):
    """Normalized Intrusion Set (e.g. APT1, FIN6, G0007)."""

    x_mitre_aliases: List[str] = Field(default_factory=list, description="Alternative names / aliases")


class Campaign(AttackObject):
    """Normalized Campaign representational object."""

    x_mitre_first_seen: Optional[str] = Field(default=None, description="Timestamp of first seen activity")
    x_mitre_last_seen: Optional[str] = Field(default=None, description="Timestamp of last seen activity")


class Mitigation(AttackObject):
    """Normalized Mitigation guidance (e.g. M1027)."""
    pass


class DataSource(AttackObject):
    """Normalized Data Source (e.g. Process, Active Directory, Network Traffic)."""
    pass


class DataComponent(AttackObject):
    """Normalized Data Component (e.g. Process Creation, Credential Request)."""
    
    x_mitre_data_source_ref: str = Field(..., description="Ref to parent data source object")


class Relationship(BaseModel):
    """Normalized Relationship representing links between ATT&CK entities (e.g. uses, mitigates, subtechnique-of)."""

    id: str = Field(..., description="The STIX ID of the relationship")
    type: str = "relationship"
    relationship_type: str = Field(..., description="Type of relationship (e.g. uses, mitigates, subtechnique-of)")
    source_ref: str = Field(..., description="Source STIX ID")
    target_ref: str = Field(..., description="Target STIX ID")
    description: Optional[str] = Field(default=None, description="Details about the relationship")
    created: str = Field(..., description="Creation timestamp")
    modified: str = Field(..., description="Last modified timestamp")
    x_mitre_deprecated: bool = Field(default=False, description="Whether the relationship is deprecated")


class Identity(BaseModel):
    """Identity representation (e.g. MITRE or threat actors)."""

    id: str
    type: str = "identity"
    name: str
    description: Optional[str] = None
    created: str
    modified: str


class MarkingDefinition(BaseModel):
    """Marking Definition representational object."""

    id: str
    type: str = "marking-definition"
    definition_type: str
    definition: Dict[str, Any]
    created: str
