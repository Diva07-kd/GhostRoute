"""
GhostRoute — LOLBAS Event Pydantic Models
===========================================
Strongly typed models representing Living-off-the-Land Binaries (LOLBins), Scripts, and DLLs.
Includes capability flags, command examples, OSSEM target fields, and ATT&CK mappings.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class LolbasCommandExample(BaseModel):
    """Represents a specific command execution example and its details."""

    command: str = Field(..., description="The command line invocation example")
    description: str = Field(..., description="Explanation of what this command accomplishes")
    mitigation: Optional[str] = Field(default=None, description="Recommended remediation or configuration check")


class WindowsEventMapping(BaseModel):
    """Represents linked Event ID codes that track execution of this binary."""

    event_ids: List[str] = Field(default_factory=list, description="Associated Event ID strings (e.g. 4688, 1)")
    description: str = Field(..., description="Auditing or log channel context")


class OSSEMMapping(BaseModel):
    """Represents target OSSEM CDM Event fields containing this binary's details."""

    mapped_fields: Dict[str, str] = Field(default_factory=dict, description="Mapped properties (e.g. Image -> process.path)")


class AttackMapping(BaseModel):
    """Represents linked MITRE ATT&CK technique and data component references."""

    techniques: List[str] = Field(default_factory=list, description="Linked ATT&CK Technique IDs (e.g. T1218.011)")
    tactics: List[str] = Field(default_factory=list, description="Linked ATT&CK Tactics (e.g. Defense Evasion, Execution)")
    data_source: str = Field(..., description="Mapped ATT&CK Data Source (e.g. Process)")
    data_component: str = Field(..., description="Mapped ATT&CK Data Component (e.g. Process Creation)")


class LolbasEntry(BaseModel):
    """
    Complete catalog record for a Living-off-the-Land binary, script, or DLL.
    """

    name: str = Field(..., description="Standard binary executable filename (e.g. certutil.exe)")
    display_name: str = Field(..., description="User-friendly name")
    aliases: List[str] = Field(default_factory=list, description="Known common aliases or names")
    executable_path: str = Field(..., description="Typical installation or execution file path")
    type: str = Field(..., description="Type classification (executable, script, library)")
    supported_platforms: List[str] = Field(default_factory=list, description="Supported target OS versions")
    description: str = Field(..., description="Overview of the binary and how it is abused")
    categories: List[str] = Field(default_factory=list, description="Audit categories (e.g. Utilities, Shells)")
    capabilities: List[str] = Field(default_factory=list, description="Abuse functions (Execution, Download, Defense Evasion, Credential Access, etc.)")
    commands: List[LolbasCommandExample] = Field(default_factory=list, description="Typical command execution signatures")
    common_abuse_patterns: List[str] = Field(default_factory=list, description="Adversary abuse behaviors")
    detection_notes: List[str] = Field(default_factory=list, description="Lead detection notes for engineering rules")
    references: List[str] = Field(default_factory=list, description="References to the official LOLBAS catalog pages")

    # Mappings to external taxonomies
    windows_events: List[WindowsEventMapping] = Field(default_factory=list, description="Windows Event log integrations")
    ossem: OSSEMMapping = Field(..., description="OSSEM Common Data Model mapping")
    attack: AttackMapping = Field(..., description="MITRE ATT&CK mapping context")
