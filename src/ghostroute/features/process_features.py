"""
GhostRoute — Process Feature Extraction (Phase 2)
===================================================
Extracts process ancestral chains, rarity, transitions, and lineage behaviors.
"""

from __future__ import annotations

from collections import Counter
import math
from typing import Any

from ghostroute.schema.canonical_event import CanonicalEvent


def extract_process_features(event: CanonicalEvent, store: Any) -> dict[str, Any]:
    """
    Extract process-level context and lineage features causally.
    """
    src = event.src_entity
    cmd_str = (event.command_line or "").lower()
    proc_str = (event.process_name or "").lower()
    parent_str = (event.parent_process or "").lower()

    # Core original process feature
    process_prior_count = store.get_process_count(src, event.process_name)

    # 1. Process chain depth & parent process depth
    depth = 0
    curr = parent_str
    visited = set()
    while curr and curr not in visited:
        visited.add(curr)
        depth += 1
        curr = store._process_lineage.get(curr)

    parent_depth = max(0, depth - 1)

    # 2. Child process count
    child_count = 0
    if proc_str:
        child_count = sum(1 for p, parent in store._process_lineage.items() if parent == proc_str)

    # 3. Ancestry entropy
    parents = [store._process_lineage[proc.lower()] for (s, proc), val in store._process_counts.items() if s == src and proc.lower() in store._process_lineage]
    if not parents:
        ancestry_ent = 0.0
    else:
        c = Counter(parents)
        n = len(parents)
        ancestry_ent = -sum((count / n) * math.log2(count / n) for count in c.values())

    # 4. Command line Jaccard similarity to last command
    cmd_sim = 0.0
    last_cmd = store._last_command.get(src, "")
    if last_cmd and cmd_str:
        s1 = set(cmd_str)
        s2 = set(last_cmd)
        cmd_sim = len(s1 & s2) / len(s1 | s2) if (s1 | s2) else 0.0

    # 5. Process rarity in running profile
    spawn_count = store._process_spawn_counts.get(proc_str, 0)
    proc_rarity = 1.0 / (spawn_count + 1)

    # 6. New process after login (logon within last 5s)
    logons = store._entity_logon_timestamps.get(src, [])
    new_proc = False
    if logons:
        gap = (event.timestamp - logons[-1]).total_seconds()
        if gap >= 0.0 and gap < 5.0:
            new_proc = True

    # 7. Service spawn depth
    service_spawn = 0
    if any(s in visited for s in ["services.exe", "svchost.exe"]):
        service_spawn = depth

    # 8. Parent-child consistency ratio
    # If the parent-child pair has been seen in history, we treat it as consistent
    consistency = 1.0
    if proc_str and parent_str:
        has_pair = proc_str in store._parent_child_pairs.get(parent_str, set())
        consistency = 1.0 if has_pair else 0.0

    # 9. Process transition probability
    transition_prob = 1.0
    if proc_str and parent_str:
        trans_count = store._process_transitions.get((parent_str, proc_str), 0)
        parent_spawns = store._process_spawn_counts.get(parent_str, 0)
        transition_prob = trans_count / parent_spawns if parent_spawns > 0 else 1.0

    return {
        "process_prior_count_for_src_entity": process_prior_count,
        "process_chain_depth": depth,
        "parent_process_depth": parent_depth,
        "child_process_count": child_count,
        "ancestry_entropy": ancestry_ent,
        "command_line_similarity": cmd_sim,
        "process_rarity": proc_rarity,
        "new_process_after_login": new_proc,
        "service_spawn_depth": service_spawn,
        "parent_child_consistency": consistency,
        "process_transition_probability": transition_prob,
    }
