"""
GhostRoute — OSSEM Provider Mapping for Zeek Logs
"""

PROVIDER_NAME = "zeek"
LOG_TYPE = "zeek"
SCHEMA_VERSION = "1.0.0"

FIELD_MAPPINGS = {
    "ts": "timestamp",
    "uid": "event_id",
    "id.orig_h": "network.source_ip",
    "id.orig_p": "network.source_port",
    "id.resp_h": "network.dest_ip",
    "id.resp_p": "network.dest_port",
    "proto": "network.protocol",
    "query": "dns.query",
    "qtype_name": "dns.query_type",
    "rcode_name": "dns.response_code",
    "answers": "dns.resolved_ips",
}

TYPE_CONVERSIONS = {
    "network.source_port": "int",
    "network.dest_port": "int",
}

DEFAULT_VALUES = {
    "event_code": "zeek_connection",
}

REQUIRED_FIELDS = ["timestamp", "network.source_ip", "network.dest_ip"]

ATTACK_MAPPINGS = {
    "zeek_connection": ("Network Traffic", "Network Connection"),
}
