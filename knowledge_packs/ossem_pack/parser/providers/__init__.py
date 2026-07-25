"""
GhostRoute — OSSEM Telemetry Providers Package
"""

from __future__ import annotations

from knowledge_packs.ossem_pack.parser.providers import (
    cef,
    cloudtrail,
    suricata,
    syslog,
    sysmon,
    windows,
    zeek,
)

PROVIDERS = {
    "windows": windows,
    "sysmon": sysmon,
    "zeek": zeek,
    "suricata": suricata,
    "syslog": syslog,
    "cef": cef,
    "cloudtrail": cloudtrail,
}
