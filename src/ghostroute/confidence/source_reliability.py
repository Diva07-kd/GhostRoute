"""
GhostRoute — Source Reliability Model
=====================================
Defines default reliability weights for heterogeneous telemetry sources.
"""

from __future__ import annotations

# Expert-defined source reliability mappings
DEFAULT_SOURCE_RELIABILITY: dict[str, float] = {
    "sysmon": 0.98,
    "cloudtrail": 0.95,
    "azure_ad": 0.94,
    "edr": 0.96,
    "linux_audit": 0.93,
    "windows_events": 0.90,
    "firewall": 0.92,
    "zeek": 0.91,
    "suricata": 0.91,
    "vpn_logs": 0.88,
    "proxy_logs": 0.81,
    "dns_logs": 0.78,
    "sigma": 0.95,
}


def get_source_reliability(source: str) -> float:
    """
    Look up source reliability, defaulting to a nominal baseline if unknown.
    """
    key = source.lower().replace(" ", "_")
    return DEFAULT_SOURCE_RELIABILITY.get(key, 0.80)
