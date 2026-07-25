"""
GhostRoute — OSSEM Provider Mapping for Linux Syslog
"""

PROVIDER_NAME = "syslog"
LOG_TYPE = "syslog"
SCHEMA_VERSION = "1.0.0"

FIELD_MAPPINGS = {
    "time": "timestamp",
    "host": "host.hostname",
    "message": "event_name",
    "app": "process.name",
    "pid": "process.id",
}

TYPE_CONVERSIONS = {
    "process.id": "str",
}

DEFAULT_VALUES = {
    "host.os": "linux",
    "event_code": "syslog_msg",
}

REQUIRED_FIELDS = ["timestamp", "host.hostname", "event_name"]

ATTACK_MAPPINGS = {
    "syslog_msg": ("Logon Session", "Logon Session Creation"),
}
