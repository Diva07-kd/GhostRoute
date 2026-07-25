"""
GhostRoute — Telemetry Session Tracker
=========================================
Tracks process hierarchies, logon sessions, and network execution chains.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from telemetry.models import CanonicalTelemetry


class ProcessNode:
    """Node representing a process in an execution hierarchy tree."""
    def __init__(self, pid: int, path: str, command_line: Optional[str] = None) -> None:
        self.pid = pid
        self.path = path
        self.command_line = command_line
        self.children: List[ProcessNode] = []


class SessionTracker:
    """
    Builds process execution trees and user logon session structures.
    """

    def build_process_trees(self, events: List[CanonicalTelemetry]) -> List[ProcessNode]:
        """Construct process execution trees from process start events."""
        nodes: Dict[int, ProcessNode] = {}
        roots: List[ProcessNode] = []

        # 1. Create nodes for all processes
        for ev in events:
            if ev.pid is not None and ev.process_path:
                nodes[ev.pid] = ProcessNode(ev.pid, ev.process_path, ev.command_line)

        # 2. Wire child nodes to parent nodes
        for ev in events:
            if ev.pid is not None and ev.ppid is not None:
                parent = nodes.get(ev.ppid)
                child = nodes.get(ev.pid)
                if parent and child and child not in parent.children:
                    parent.children.append(child)
                elif child and not parent:
                    # If parent process not found, child acts as root
                    if child not in roots:
                        roots.append(child)

        # 3. Collect roots (nodes with no known parent)
        pids_with_parents = set()
        for parent_node in nodes.values():
            for child in parent_node.children:
                pids_with_parents.add(child.pid)

        for node in nodes.values():
            if node.pid not in pids_with_parents and node not in roots:
                roots.append(node)

        return roots
