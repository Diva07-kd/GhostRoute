"""
GhostRoute — OSSEM Provider Mapping for ArcSight Common Event Format (CEF)
"""

PROVIDER_NAME = "cef"
LOG_TYPE = "cef"
SCHEMA_VERSION = "1.0.0"

FIELD_MAPPINGS = {
    "rt": "timestamp",
    "shost": "host.hostname",
    "suser": "user.name",
    "spriv": "user.type",
    "filePath": "file.path",
    "src": "network.source_ip",
    "spt": "network.source_port",
    "dst": "network.dest_ip",
    "dpt": "network.dest_port",
    "proto": "network.protocol",
    "name": "event_name",
    "deviceEventClassId": "event_code",
}

TYPE_CONVERSIONS = {
    "network.source_port": "int",
    "network.dest_port": "int",
    "event_code": "str",
}

DEFAULT_VALUES = {
    "event_code": "cef_generic",
}

REQUIRED_FIELDS = ["timestamp", "event_name"]

ATTACK_MAPPINGS = {
    "cef_generic": ("Logon Session", "Logon Session Creation"),
}
