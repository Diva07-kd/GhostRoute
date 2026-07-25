"""
GhostRoute — Windows Event Field Metadata Dictionary
======================================================
Provides metadata descriptions and standard classifications for common raw fields
found in Windows Security, Sysmon, and PowerShell logs.
"""

from __future__ import annotations

from typing import Dict, Optional


class FieldMetadata:
    """Represents definition and auditing data type for a Windows log field."""

    def __init__(self, name: str, datatype: str, description: str) -> None:
        self.name = name
        self.datatype = datatype
        self.description = description


# Static lookup index for raw Windows Event fields
FIELDS: Dict[str, FieldMetadata] = {
    "TargetUserName": FieldMetadata("TargetUserName", "str", "The account name of the user who logged on or failed authentication."),
    "TargetDomainName": FieldMetadata("TargetDomainName", "str", "The Active Directory domain name of the user."),
    "LogonType": FieldMetadata("LogonType", "str", "Windows logon type code (e.g. 2 = Interactive, 3 = Network)."),
    "NewProcessName": FieldMetadata("NewProcessName", "str", "Full filesystem path to the created process executable."),
    "CommandLine": FieldMetadata("CommandLine", "str", "The complete command-line string used to invoke the process."),
    "SubjectUserName": FieldMetadata("SubjectUserName", "str", "The name of the user who initiated the event action."),
    "ServiceName": FieldMetadata("ServiceName", "str", "Name of the newly registered or started system service."),
    "ServiceFileName": FieldMetadata("ServiceFileName", "str", "Executable service path or loaded kernel driver binary."),
    "Image": FieldMetadata("Image", "str", "Absolute path to the running process executable (Sysmon style)."),
    "ParentImage": FieldMetadata("ParentImage", "str", "Absolute path to the parent process executable."),
    "ScriptBlockText": FieldMetadata("ScriptBlockText", "str", "Complete text block evaluated and executed by PowerShell engine."),
}


class FieldDictionary:
    """Lookup engine for Windows field audit metadata definitions."""

    def get_field_definition(self, name: str) -> Optional[FieldMetadata]:
        return FIELDS.get(name)
