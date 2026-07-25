"""
GhostRoute — OSSEM Provider Mapping for Windows Sysmon Logs
"""

PROVIDER_NAME = "sysmon"
LOG_TYPE = "sysmon"
SCHEMA_VERSION = "1.0.0"

FIELD_MAPPINGS = {
    "EventID": "event_code",
    "UtcTime": "timestamp",
    "Computer": "host.hostname",
    "User": "user.name",
    "Image": "process.path",
    "ParentImage": "process.parent_path",
    "CommandLine": "process.command_line",
    "ProcessId": "process.id",
    "ParentProcessId": "process.parent_id",
    "ProcessGuid": "process.guid",
    "ParentProcessGuid": "process.parent_guid",
    "TargetFilename": "file.path",
    "SourceIp": "network.source_ip",
    "SourcePort": "network.source_port",
    "DestinationIp": "network.dest_ip",
    "DestinationPort": "network.dest_port",
    "Protocol": "network.protocol",
    "TargetObject": "registry.key_path",
    "Details": "registry.value_data",
}

TYPE_CONVERSIONS = {
    "event_code": "str",
    "process.id": "str",
    "process.parent_id": "str",
    "network.source_port": "int",
    "network.dest_port": "int",
}

DEFAULT_VALUES = {
    "host.os": "windows",
}

REQUIRED_FIELDS = ["event_code", "timestamp", "host.hostname"]

ATTACK_MAPPINGS = {
    "1": ("Process", "Process Creation"),
    "3": ("Network Traffic", "Network Connection"),
    "11": ("File", "File Creation"),
    "12": ("Windows Registry", "Registry Key Creation"),
    "13": ("Windows Registry", "Registry Value Modification"),
}
