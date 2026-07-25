"""
GhostRoute — Windows Event Pydantic Models
============================================
Strongly typed models representing Windows Security, Sysmon, and PowerShell event definitions,
including investigation guidelines and OSSEM/ATT&CK mapping associations.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class OSSEMMapping(BaseModel):
    """Represents target OSSEM CDM Event and entity mapping properties."""

    event_name: str = Field(..., description="Target normalized OSSEM event name")
    mapped_fields: Dict[str, str] = Field(default_factory=dict, description="Mapped vendor field to OSSEM CDM field")


class AttackMapping(BaseModel):
    """Represents linked MITRE ATT&CK technique and data component references."""

    techniques: List[str] = Field(default_factory=list, description="Linked ATT&CK Technique IDs (e.g. T1558.003)")
    data_source: str = Field(..., description="Mapped ATT&CK Data Source (e.g. Active Directory)")
    data_component: str = Field(..., description="Mapped ATT&CK Data Component (e.g. Credential Request)")


class WindowsEventMetadata(BaseModel):
    """
    Complete metadata details for a specific Windows or Sysmon Event ID.
    Includes investigative steps, severity, and taxonomy associations.
    """

    event_id: str = Field(..., description="Windows Event ID or Sysmon Event ID (as string)")
    provider: str = Field(..., description="Log provider (e.g. Microsoft-Windows-Security-Auditing, Sysmon)")
    channel: str = Field(..., description="Log channel (e.g. Security, Microsoft-Windows-Sysmon/Operational)")
    category: str = Field(..., description="Event audit category (e.g. Logon/Logoff, Process Creation)")
    severity: str = Field(default="Informational", description="Audit severity (e.g. Low, Medium, High)")
    description: str = Field(..., description="Explanation of what this event code represents")
    trigger_conditions: str = Field(..., description="Technical conditions under which this event is logged")
    important_fields: List[str] = Field(default_factory=list, description="List of key fields for auditing (e.g. LogonType, ProcessId)")
    typical_frequency: str = Field(default="Low", description="Typical frequency baseline (e.g. High, Medium, Low)")
    common_false_positives: List[str] = Field(default_factory=list, description="Common benign administrative triggers")
    recommended_investigation: List[str] = Field(default_factory=list, description="Step-by-step investigation runbook")
    references: List[str] = Field(default_factory=list, description="External reference URLs")
    
    # OSSEM and ATT&CK linkages
    ossem: OSSEMMapping = Field(..., description="Associated OSSEM mapping schema")
    attack: Optional[AttackMapping] = Field(default=None, description="Linked ATT&CK techniques and components")
