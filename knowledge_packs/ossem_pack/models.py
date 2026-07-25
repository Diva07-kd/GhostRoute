"""
GhostRoute — OSSEM Common Data Model (CDM) Pydantic Models
============================================================
Strongly typed, immutable Pydantic models for representing normalized
cybersecurity events and sub-entities.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class BaseModelConfig(BaseModel):
    """Base configuration class enforcing immutability."""

    model_config = {
        "frozen": True,
        "populate_by_name": True,
    }


class Process(BaseModelConfig):
    """Normalized Process entity schema."""

    id: Optional[str] = Field(default=None, description="Process identifier / PID")
    parent_id: Optional[str] = Field(default=None, description="Parent Process PID")
    name: Optional[str] = Field(default=None, description="Name of the process executable")
    path: Optional[str] = Field(default=None, description="Full executable path")
    command_line: Optional[str] = Field(default=None, description="Process command line arguments")
    parent_name: Optional[str] = Field(default=None, description="Parent process executable name")
    parent_path: Optional[str] = Field(default=None, description="Parent process executable path")
    guid: Optional[str] = Field(default=None, description="Process Guid (Sysmon style)")
    parent_guid: Optional[str] = Field(default=None, description="Parent Process Guid")
    integrity_level: Optional[str] = Field(default=None, description="Integrity level of the process")


class User(BaseModelConfig):
    """Normalized User/Identity entity schema."""

    name: Optional[str] = Field(default=None, description="User name / Logon ID")
    domain: Optional[str] = Field(default=None, description="Active Directory domain name")
    sid: Optional[str] = Field(default=None, description="Windows Security Identifier (SID)")
    id: Optional[str] = Field(default=None, description="Unique account identifier")
    type: Optional[str] = Field(default=None, description="User type (e.g. system, user, service)")


class File(BaseModelConfig):
    """Normalized File system activity schema."""

    name: Optional[str] = Field(default=None, description="File name")
    path: Optional[str] = Field(default=None, description="Absolute file directory path")
    extension: Optional[str] = Field(default=None, description="File extension")
    size: Optional[int] = Field(default=None, description="File size in bytes")
    hash_md5: Optional[str] = Field(default=None, description="MD5 hash checksum")
    hash_sha256: Optional[str] = Field(default=None, description="SHA256 hash checksum")
    new_name: Optional[str] = Field(default=None, description="File name after rename")
    new_path: Optional[str] = Field(default=None, description="Absolute file path after rename")


class Registry(BaseModelConfig):
    """Normalized Windows Registry activity schema."""

    key_path: Optional[str] = Field(default=None, description="Full registry key path")
    value_name: Optional[str] = Field(default=None, description="Registry value name")
    value_data: Optional[str] = Field(default=None, description="Registry value data payload")
    operation: Optional[str] = Field(default=None, description="Registry operation (e.g. Create, Set, Delete)")


class Network(BaseModelConfig):
    """Normalized Network connection activity schema."""

    source_ip: Optional[str] = Field(default=None, description="Source IP address")
    source_port: Optional[int] = Field(default=None, description="Source network port")
    dest_ip: Optional[str] = Field(default=None, description="Destination IP address")
    dest_port: Optional[int] = Field(default=None, description="Destination network port")
    protocol: Optional[str] = Field(default=None, description="Protocol name (e.g. tcp, udp, icmp)")
    direction: Optional[str] = Field(default=None, description="Connection direction (e.g. inbound, outbound)")


class Authentication(BaseModelConfig):
    """Normalized Logon/Authentication activity schema."""

    logon_type: Optional[str] = Field(default=None, description="Windows logon type code (e.g. 3 = Network)")
    status: Optional[str] = Field(default=None, description="Logon status (e.g. success, failure)")
    failure_reason: Optional[str] = Field(default=None, description="Logon failure sub-status code")
    mechanism: Optional[str] = Field(default=None, description="Authentication protocol (e.g. Kerberos, NTLM)")


class Host(BaseModelConfig):
    """Normalized Host / Endpoint metadata schema."""

    hostname: Optional[str] = Field(default=None, description="Endpoint short hostname")
    domain: Optional[str] = Field(default=None, description="Domain membership suffix")
    os: Optional[str] = Field(default=None, description="Operating system platform")
    ip: Optional[str] = Field(default=None, description="Primary interface IP address")


class Service(BaseModelConfig):
    """Normalized Service installation/execution schema."""

    name: Optional[str] = Field(default=None, description="Service name")
    display_name: Optional[str] = Field(default=None, description="Service display name")
    image_path: Optional[str] = Field(default=None, description="Executable path of the service binary")
    status: Optional[str] = Field(default=None, description="Current service state")


class DNS(BaseModelConfig):
    """Normalized Domain Name System (DNS) query schema."""

    query: Optional[str] = Field(default=None, description="Queried domain name")
    query_type: Optional[str] = Field(default=None, description="DNS record type (e.g. A, AAAA, TXT)")
    response_code: Optional[str] = Field(default=None, description="DNS resolver response code")
    resolved_ips: List[str] = Field(default_factory=list, description="Resolved target IP addresses")


class Cloud(BaseModelConfig):
    """Normalized Cloud resource / auditing schema."""

    provider: Optional[str] = Field(default=None, description="Cloud provider (e.g. AWS, Azure, GCP)")
    service: Optional[str] = Field(default=None, description="Cloud service name")
    operation: Optional[str] = Field(default=None, description="Audited cloud operation API call")
    resource_id: Optional[str] = Field(default=None, description="Target cloud resource ARN/URI")
    caller_identity: Optional[str] = Field(default=None, description="Calling identity username/ARN")


class Kernel(BaseModelConfig):
    """Normalized OS Kernel-level event schema."""

    operation: Optional[str] = Field(default=None, description="Kernel operation API (e.g. ObRegisterCallbacks)")
    driver_name: Optional[str] = Field(default=None, description="Kernel driver name")
    driver_path: Optional[str] = Field(default=None, description="Loaded driver executable path")


class Event(BaseModelConfig):
    """
    Central Canonical OSSEM Event Model.
    Wraps standard logging metadata and individual sub-entity contexts.
    """

    event_id: str = Field(..., description="Unique event identifier")
    timestamp: str = Field(..., description="ISO 8601 UTC timestamp")
    provider: str = Field(..., description="Ingestion log source provider (e.g. Windows Sysmon)")
    event_code: Optional[str] = Field(default=None, description="Vendor-specific Event ID code (e.g. 4624)")
    event_name: Optional[str] = Field(default=None, description="Normalized event type classification")
    
    # Sub-entity context schemas
    host: Optional[Host] = None
    process: Optional[Process] = None
    user: Optional[User] = None
    file: Optional[File] = None
    registry: Optional[Registry] = None
    network: Optional[Network] = None
    auth: Optional[Authentication] = None
    service: Optional[Service] = None
    dns: Optional[DNS] = None
    cloud: Optional[Cloud] = None
    kernel: Optional[Kernel] = None

    # ATT&CK Linkage fields
    attack_data_source: Optional[str] = Field(default=None, description="Mapped ATT&CK Data Source reference")
    attack_data_component: Optional[str] = Field(default=None, description="Mapped ATT&CK Data Component reference")

    # Extra/unmapped raw telemetry properties preserved for compatibility
    unmapped_fields: Dict[str, Any] = Field(default_factory=dict, description="Preserved vendor-specific parameters")
