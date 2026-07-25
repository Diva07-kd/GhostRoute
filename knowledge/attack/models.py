"""
GhostRoute — MITRE ATT&CK STIE Pydantic Models
"""

from __future__ import annotations

from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field


class Reference(BaseModel):
    source_name: str
    description: Optional[str] = None
    url: Optional[str] = None
    external_id: Optional[str] = None


class KillChainPhase(BaseModel):
    kill_chain_name: str
    phase_name: str


class AttackTactic(BaseModel):
    id: str
    stix_id: str
    name: str
    description: str
    short_name: str
    references: List[Reference] = Field(default_factory=list)


class Technique(BaseModel):
    id: str
    stix_id: str
    name: str
    description: str
    platforms: List[str] = Field(default_factory=list)
    permissions_required: List[str] = Field(default_factory=list)
    detection: Optional[str] = None
    data_sources: List[str] = Field(default_factory=list)
    data_components: List[str] = Field(default_factory=list)
    defense_bypass: List[str] = Field(default_factory=list)
    impact: Optional[str] = None
    collection: Optional[str] = None
    command_examples: List[str] = Field(default_factory=list)
    references: List[Reference] = Field(default_factory=list)
    kill_chain_phases: List[KillChainPhase] = Field(default_factory=list)
    
    # Hierarchical linking
    parent_id: Optional[str] = None
    subtechniques: List[str] = Field(default_factory=list)
    
    # State flags
    deprecated: bool = False
    revoked: bool = False
    revoked_by: Optional[str] = None


class SubTechnique(Technique):
    parent_id: str  # Override as required


class Mitigation(BaseModel):
    id: str
    stix_id: str
    name: str
    description: str
    references: List[Reference] = Field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False


class ThreatGroup(BaseModel):
    id: str
    stix_id: str
    name: str
    description: Optional[str] = None
    aliases: List[str] = Field(default_factory=list)
    references: List[Reference] = Field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False


class Malware(BaseModel):
    id: str
    stix_id: str
    name: str
    description: Optional[str] = None
    platforms: List[str] = Field(default_factory=list)
    aliases: List[str] = Field(default_factory=list)
    references: List[Reference] = Field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False


class Tool(BaseModel):
    id: str
    stix_id: str
    name: str
    description: Optional[str] = None
    platforms: List[str] = Field(default_factory=list)
    aliases: List[str] = Field(default_factory=list)
    references: List[Reference] = Field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False


class Campaign(BaseModel):
    id: str
    stix_id: str
    name: str
    description: Optional[str] = None
    aliases: List[str] = Field(default_factory=list)
    references: List[Reference] = Field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False


class DataSource(BaseModel):
    id: str
    stix_id: str
    name: str
    description: Optional[str] = None
    references: List[Reference] = Field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False


class DataComponent(BaseModel):
    id: str
    stix_id: str
    name: str
    description: Optional[str] = None
    data_source_id: str
    references: List[Reference] = Field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False


class Asset(BaseModel):
    id: str
    stix_id: str
    name: str
    description: Optional[str] = None
    platforms: List[str] = Field(default_factory=list)
    references: List[Reference] = Field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False


class Relationship(BaseModel):
    id: str
    type: str
    source_ref: str
    target_ref: str
    description: Optional[str] = None
    references: List[Reference] = Field(default_factory=list)


class AttackVersion(BaseModel):
    version: str
    release_date: Optional[str] = None
    bundle_hash: Optional[str] = None
    schema_version: str = "2.1"
    change_history: List[str] = Field(default_factory=list)


class AttackBundle(BaseModel):
    version: AttackVersion
    tactics: Dict[str, AttackTactic] = Field(default_factory=dict)
    techniques: Dict[str, Technique] = Field(default_factory=dict)
    mitigations: Dict[str, Mitigation] = Field(default_factory=dict)
    groups: Dict[str, ThreatGroup] = Field(default_factory=dict)
    malware: Dict[str, Malware] = Field(default_factory=dict)
    tools: Dict[str, Tool] = Field(default_factory=dict)
    campaigns: Dict[str, Campaign] = Field(default_factory=dict)
    data_sources: Dict[str, DataSource] = Field(default_factory=dict)
    data_components: Dict[str, DataComponent] = Field(default_factory=dict)
    assets: Dict[str, Asset] = Field(default_factory=dict)
    relationships: List[Relationship] = Field(default_factory=list)
