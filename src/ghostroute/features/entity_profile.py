"""
GhostRoute — Entity Profile Store (Phase 2)
=============================================
`EntityProfileStore` maintains per-entity running state for causal feature
computation. It is the heart of the leakage-safety guarantee.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import TYPE_CHECKING

import networkx as nx

if TYPE_CHECKING:
    from ghostroute.schema.canonical_event import CanonicalEvent


class EntityProfileStore:
    """
    In-memory, causal running state for per-entity behavioural features.
    Maintains all timeline and graph states causally to prevent lookahead leakage.
    """

    def __init__(self) -> None:
        # Core previous counts
        self._pair_counts: dict[tuple[str, str | None], int] = defaultdict(int)
        self._process_counts: dict[tuple[str, str], int] = defaultdict(int)
        self._event_type_counts: dict[tuple[str, str], int] = defaultdict(int)
        self._entity_last_seen: dict[str, datetime] = {}
        self._entity_dst_seen: dict[str, set[str]] = defaultdict(set)

        # --- Mistake 3 Behavioral/Temporal/Process States ---
        # Timeline lists of datetimes per source entity
        self._entity_timestamps: dict[str, list[datetime]] = defaultdict(list)
        self._entity_logon_timestamps: dict[str, list[datetime]] = defaultdict(list)

        # Logon/Authentication statistics
        self._entity_failed_logins: dict[str, int] = defaultdict(int)
        self._entity_successful_logins: dict[str, int] = defaultdict(int)

        # Last seen event occurrences
        self._user_last_seen: dict[str, datetime] = {}
        self._host_last_seen: dict[str, datetime] = {}
        self._lateral_movement_timestamps: list[datetime] = []

        # Tool executions & events counts
        self._admin_tool_counts: dict[str, int] = defaultdict(int)
        self._service_creation_counts: dict[str, int] = defaultdict(int)
        self._remote_execution_counts: dict[str, int] = defaultdict(int)
        self._credential_access_counts: dict[str, int] = defaultdict(int)

        # Process lineage and consistency state
        self._parent_child_pairs: dict[str, set[str]] = defaultdict(set)
        self._process_lineage: dict[str, str] = {}
        self._process_spawn_counts: dict[str, int] = defaultdict(int)
        self._last_command: dict[str, str] = {}
        # process transitions: (parent, child) -> count
        self._process_transitions: dict[tuple[str, str], int] = defaultdict(int)

        # Causal NetworkX MultiDiGraph representing history up to current event
        self.running_graph = nx.MultiDiGraph()

    # ------------------------------------------------------------------
    # READ methods — call these BEFORE record_event()
    # ------------------------------------------------------------------

    def get_pair_count(self, src: str, dst: str | None) -> int:
        return self._pair_counts[(src, dst)]

    def get_pair_is_novel(self, src: str, dst: str | None) -> bool:
        return self._pair_counts[(src, dst)] == 0

    def get_process_count(self, src: str, process_name: str | None) -> int | None:
        if process_name is None:
            return None
        return self._process_counts[(src, process_name)]

    def get_dst_fanout(self, src: str) -> int:
        return len(self._entity_dst_seen[src])

    def get_event_type_count(self, src: str, event_type_value: str) -> int:
        return self._event_type_counts[(src, event_type_value)]

    def get_seconds_since_last(self, src: str, current_ts: datetime) -> float | None:
        last = self._entity_last_seen.get(src)
        if last is None:
            return None
        delta = current_ts - last
        return delta.total_seconds()

    # ------------------------------------------------------------------
    # WRITE method — call this AFTER all reads for the current event
    # ------------------------------------------------------------------

    def record_event(self, event: CanonicalEvent) -> None:
        """Update all internal state to reflect that `event` has now been observed."""
        src = event.src_entity
        dst = event.dst_entity
        ts = event.timestamp
        ev_type = event.event_type.value

        # Increment counts
        self._pair_counts[(src, dst)] += 1
        if event.process_name is not None:
            self._process_counts[(src, event.process_name)] += 1
            self._process_spawn_counts[event.process_name] += 1
        self._event_type_counts[(src, ev_type)] += 1
        self._entity_last_seen[src] = ts

        if dst is not None:
            self._entity_dst_seen[src].add(dst)

        # Update lists and stats
        self._entity_timestamps[src].append(ts)
        self._user_last_seen[src] = ts
        if dst is not None:
            self._host_last_seen[dst] = ts
        self._host_last_seen[src] = ts

        # Logon/Authentication state
        is_logon = (ev_type == "logon")
        if is_logon:
            self._entity_logon_timestamps[src].append(ts)
            cmd = (event.command_line or "").lower()
            # Simplistic checks for failed login indicator
            is_failed = "fail" in cmd or "error" in cmd or event.extra.get("status") == "failed"
            if is_failed:
                self._entity_failed_logins[src] += 1
            else:
                self._entity_successful_logins[src] += 1

        # Check for admin tool usage (mimikatz, psexec, wmic, powershell, cmd, vssadmin)
        cmd_str = (event.command_line or "").lower()
        proc_str = (event.process_name or "").lower()
        parent_str = (event.parent_process or "").lower()

        is_admin_tool = any(
            t in proc_str or t in cmd_str
            for t in ["mimikatz", "psexec", "wmic", "powershell.exe", "vssadmin", "nlasvc"]
        )
        if is_admin_tool:
            self._admin_tool_counts[src] += 1

        # Service creation indicator
        if "sc.exe" in proc_str or "create" in cmd_str or ev_type == "service_create":
            self._service_creation_counts[src] += 1

        # Remote execution indicator
        if any(r in cmd_str for r in ["winrm", "powershell -encodedcommand", "powershell.exe -encodedcommand", "wmi"]):
            self._remote_execution_counts[src] += 1

        # Credential access indicator
        if "lsass" in cmd_str or "secutil" in cmd_str or "procdump" in cmd_str:
            self._credential_access_counts[src] += 1

        # Process transitions
        if proc_str and parent_str:
            self._parent_child_pairs[parent_str].add(proc_str)
            self._process_lineage[proc_str] = parent_str
            self._process_transitions[(parent_str, proc_str)] += 1
        if event.command_line:
            self._last_command[src] = event.command_line

        # Check lateral movement type event
        if is_logon and dst is not None:
            self._lateral_movement_timestamps.append(ts)

        # Graph Structural update (Causal network graph)
        if dst is not None:
            self.running_graph.add_node(src, node_type="entity")
            self.running_graph.add_node(dst, node_type="entity")
            self.running_graph.add_edge(src, dst, key=event.event_id)
        else:
            self.running_graph.add_node(src, node_type="entity")

    # ------------------------------------------------------------------
    # Inspection helpers (for tests and debugging)
    # ------------------------------------------------------------------

    @property
    def entity_count(self) -> int:
        return len(self._entity_last_seen)

    @property
    def total_pairs_seen(self) -> int:
        return sum(self._pair_counts.values())

    def __repr__(self) -> str:
        return f"EntityProfileStore(entities={self.entity_count})"
