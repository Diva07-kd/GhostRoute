"""
GhostRoute — OSSEM Provider Mapping for Native Windows Event Logs
"""

PROVIDER_NAME = "windows"
LOG_TYPE = "evtx"
SCHEMA_VERSION = "1.0.0"

FIELD_MAPPINGS = {
    "EventID": "event_code",
    "TimeCreated": "timestamp",
    "Computer": "host.hostname",
    "TargetUserName": "user.name",
    "TargetDomainName": "user.domain",
    "TargetUserSid": "user.sid",
    "NewProcessName": "process.path",
    "ParentProcessName": "process.parent_path",
    "CommandLine": "process.command_line",
    "ProcessId": "process.id",
    "LogonType": "auth.logon_type",
    "IpAddress": "network.source_ip",
    "IpPort": "network.source_port",
    "ServiceName": "service.name",
    "ServiceFileName": "service.image_path",
}

TYPE_CONVERSIONS = {
    "event_code": "str",
    "process.id": "str",
    "auth.logon_type": "str",
    "network.source_port": "int",
}

DEFAULT_VALUES = {
    "host.os": "windows",
}

REQUIRED_FIELDS = ["event_code", "timestamp", "host.hostname"]

# Mappings of Event Codes -> ATT&CK (DataSource, DataComponent)
ATTACK_MAPPINGS = {
    "4624": ("Logon Session", "Logon Session Creation"),
    "4625": ("Logon Session", "Logon Session Metadata"),
    "4688": ("Process", "Process Creation"),
    "4769": ("Active Directory", "Credential Request"),
    "7045": ("Service", "Service Creation"),
}
