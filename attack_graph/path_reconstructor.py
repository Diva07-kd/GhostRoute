"""
GhostRoute — Path Reconstructor
==================================
Implements time-respecting DFS traversal to identify loop-free attack progression paths.
"""

from __future__ import annotations

import datetime
from typing import List, Set, Dict, Any, Tuple
import networkx as nx
from attack_graph.models import AttackPath


class PathReconstructor:
    """
    Traverses the attack graph along chronological transitions to rebuild attack paths.
    """

    def _parse_ts(self, val: Any) -> float:
        """Helper to get epoch timestamp representation."""
        if not val:
            return 0.0
        if isinstance(val, (int, float)):
            return float(val)
        try:
            # ISO format string
            dt = datetime.datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt.timestamp()
        except Exception:
            return 0.0

    def reconstruct_paths(
        self,
        nx_graph: nx.MultiDiGraph,
        max_gap_seconds: int = 14400,
        max_depth: int = 10
    ) -> List[AttackPath]:
        """Traverse the NetworkX graph to find chronological, time-respecting attack paths."""
        paths: List[List[Tuple[str, str, str, Dict[str, Any]]]] = []

        # Find all edges that have timestamps to use as potential starting transitions
        edges_with_ts = []
        for u, v, key, data in nx_graph.edges(keys=True, data=True):
            ts = self._parse_ts(data.get("timestamp"))
            if ts > 0:
                edges_with_ts.append((u, v, key, data, ts))

        # Sort seeds chronologically
        edges_with_ts.sort(key=lambda x: x[4])

        def extend_path(
            current_path: List[Tuple[str, str, str, Dict[str, Any]]],
            visited_nodes: Set[str],
            last_ts: float
        ) -> None:
            if len(current_path) >= max_depth:
                paths.append(current_path)
                return

            last_edge = current_path[-1]
            curr_node = last_edge[1]  # destination of the last edge

            # Find all outgoing edges from curr_node
            extended = False
            if nx_graph.has_node(curr_node):
                for _, next_node, next_key, next_data in nx_graph.out_edges(curr_node, keys=True, data=True):
                    if next_node in visited_nodes:
                        continue  # Avoid loops

                    next_ts = self._parse_ts(next_data.get("timestamp"))
                    # If next edge does not have a timestamp, we can still traverse it but we don't advance time
                    if next_ts > 0:
                        if next_ts < last_ts:
                            continue  # Must be chronological
                        
                        gap = next_ts - last_ts
                        if gap > max_gap_seconds:
                            continue  # Respect temporal gap boundary

                    extended = True
                    extend_path(
                        current_path + [(curr_node, next_node, next_key, next_data)],
                        visited_nodes | {next_node},
                        next_ts if next_ts > 0 else last_ts
                    )

            if not extended:
                paths.append(current_path)

        # Execute DFS from each seed
        for u, v, key, data, ts in edges_with_ts:
            extend_path([(u, v, key, data)], {u, v}, ts)

        # Deduplicate paths
        unique_paths: List[List[Tuple[str, str, str, Dict[str, Any]]]] = []
        seen = set()
        for p in paths:
            sig = ",".join(step[2] for step in p)
            if sig not in seen:
                seen.add(sig)
                unique_paths.append(p)

        # Convert to AttackPath models
        attack_paths: List[AttackPath] = []
        for up in unique_paths:
            hops = [up[0][0]]
            edges_list = []
            for step in up:
                hops.append(step[1])
                edges_list.append(step[2])

            attack_paths.append(
                AttackPath(
                    hops=hops,
                    edges=edges_list,
                    timeline_consistent=True
                )
            )

        # Filter sub-paths in favor of longer paths
        final_paths = []
        attack_paths.sort(key=lambda x: len(x.hops), reverse=True)
        for p in attack_paths:
            p_sig = ",".join(p.edges)
            is_sub = False
            for existing in final_paths:
                ex_sig = ",".join(existing.edges)
                if f",{p_sig}," in f",{ex_sig},":
                    is_sub = True
                    break
            if not is_sub:
                final_paths.append(p)

        return final_paths
