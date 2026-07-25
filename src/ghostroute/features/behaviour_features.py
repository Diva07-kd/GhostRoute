"""
GhostRoute — Attack Behaviour Feature Extraction (Phase 2)
============================================================
Extracts attack pattern, lateral movement, and privilege behaviors causally.
"""

from __future__ import annotations

from typing import Any

from ghostroute.schema.canonical_event import CanonicalEvent


def extract_behaviour_features(event: CanonicalEvent, store: Any) -> dict[str, Any]:
    """
    Extract behavioral features representing attacker activity.
    """
    src = event.src_entity
    dst = event.dst_entity
    ts = event.timestamp

    cmd_str = (event.command_line or "").lower()
    proc_str = (event.process_name or "").lower()

    # Core original features
    prior_pair = store.get_pair_count(src, dst)
    is_novel = store.get_pair_is_novel(src, dst)
    fanout = store.get_dst_fanout(src)
    prior_ev_type = store.get_event_type_count(src, event.event_type.value)

    # Lateral speed: count of lateral moves in last 10 mins
    lat_moves = store._lateral_movement_timestamps
    lat_speed = sum(1 for t in lat_moves if (ts - t).total_seconds() <= 600.0)

    # Privilege escalation depth check
    priv_escalation = 0
    if any(p in cmd_str or p in proc_str for p in ["whoami /priv", "runas", "bypass", "getsystem", "uac"]):
        priv_escalation = 1

    # Credential reuse: number of distinct destination entities logged into
    cred_reuse = len(store._entity_dst_seen.get(src, set()))

    # Admin tool counts
    admin_tools = store._admin_tool_counts.get(src, 0)

    # Service creation frequency
    service_freq = float(store._service_creation_counts.get(src, 0))

    # Process injection indicator
    injection = any(p in cmd_str or p in proc_str for p in ["mimikatz", "procdump", "inject", "reflectivedll"])

    # Remote execution
    remote_exec = store._remote_execution_counts.get(src, 0)

    # Credential access
    cred_access = float(store._credential_access_counts.get(src, 0))

    # Destination and source counts
    uniq_dst = len(store._entity_dst_seen.get(src, set()))
    uniq_src = 0
    if store.running_graph.has_node(src):
        try:
            uniq_src = len(list(store.running_graph.predecessors(src)))
        except Exception:
            pass

    # Session overlap
    overlap = 1.0 if len(store._entity_logon_timestamps.get(src, [])) > 1 else 0.0

    # Host hopping rate (logons per minute in last 5 mins)
    logons = store._entity_logon_timestamps.get(src, [])
    hopping = sum(1 for t in logons if (ts - t).total_seconds() <= 300.0) / 5.0

    # Command diversity (entropy of unique processes run by src)
    import math
    from collections import Counter
    procs = [k for (s, k), v in store._process_counts.items() if s == src]
    if not procs:
        cmd_div = 0.0
    else:
        c = Counter(procs)
        n = len(procs)
        cmd_div = -sum((count / n) * math.log2(count / n) for count in c.values())

    # Living off the land tools executed
    lotl_tools = ["whoami", "nltest", "ipconfig", "net", "ping", "systeminfo", "tasklist", "hostname", "schtasks"]
    lotl_count = sum(1 for tool in lotl_tools if tool in proc_str or tool in cmd_str)

    # Recon activity
    recon_score = 0.0
    if any(r in cmd_str or r in proc_str for r in ["ping", "nslookup", "nmap", "net view", "query", "adfind"]):
        recon_score = 1.0

    return {
        "src_dst_pair_prior_count": prior_pair,
        "src_dst_pair_is_novel": is_novel,
        "dst_entity_fanout_for_src_entity": fanout,
        "event_type_prior_count_for_src_entity": prior_ev_type,
        "lateral_speed": float(lat_speed),
        "privilege_escalation_depth": priv_escalation,
        "credential_reuse_score": cred_reuse,
        "admin_tool_usage_count": admin_tools,
        "service_creation_frequency": service_freq,
        "process_injection_indicator": injection,
        "remote_execution_count": remote_exec,
        "credential_access_frequency": cred_access,
        "unique_destination_count": uniq_dst,
        "unique_source_count": uniq_src,
        "session_overlap_score": overlap,
        "host_hopping_rate": hopping,
        "command_diversity": cmd_div,
        "living_off_the_land_score": lotl_count,
        "recon_activity_score": recon_score,
    }
