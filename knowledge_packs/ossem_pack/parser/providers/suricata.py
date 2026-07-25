"""
GhostRoute — OSSEM Provider Mapping for Suricata Eve Alerts
"""

PROVIDER_NAME = "suricata"
LOG_TYPE = "suricata"
SCHEMA_VERSION = "1.0.0"

FIELD_MAPPINGS = {
    "timestamp": "timestamp",
    "src_ip": "network.source_ip",
    "src_port": "network.source_port",
    "dest_ip": "network.dest_ip",
    "dest_port": "network.dest_port",
    "proto": "network.protocol",
    "alert.signature": "event_name",
    "alert.category": "event_code",
}

TYPE_CONVERSIONS = {
    "network.source_port": "int",
    "network.dest_port": "int",
}

DEFAULT_VALUES = {
    "event_code": "suricata_alert",
}

REQUIRED_FIELDS = ["timestamp", "network.source_ip", "network.dest_ip", "event_name"]

ATTACK_MAPPINGS = {
    "suricata_alert": ("Network Traffic", "Network Connection"),
}
