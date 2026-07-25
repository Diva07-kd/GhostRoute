"""
GhostRoute — Time-Respecting Path Traversal
============================================
Implements a depth-first search (DFS) traversal to find time-respecting,
loop-free chains of flagged events.

Scoping Limitation
------------------
GhostRoute's Phase 5 reconstructs chains of flagged hops; incorporating
quiet intermediate hops between flagged ones is a documented future refinement,
not implemented here.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

import networkx as nx
import structlog

from ghostroute.graph.query import get_outgoing_edges_sorted
from ghostroute.reconstruction.schema import PathHop

if TYPE_CHECKING:
    pass

log = structlog.get_logger(__name__)


def _parse_timestamp(ts_val: str | datetime) -> datetime:
    if isinstance(ts_val, datetime):
        return ts_val
    return datetime.fromisoformat(ts_val)


def find_time_respecting_paths(
    graph: nx.MultiDiGraph,
    max_gap_seconds: int,
    min_hops: int = 2,
    max_path_depth: int = 15,
    filter_subpaths: bool = True,
) -> list[list[PathHop]]:
    """
    Find all time-respecting, loop-free paths of flagged events.

    Parameters
    ----------
    graph: nx.MultiDiGraph containing canonical events annotated with detections.
    max_gap_seconds: Upper bound on the time difference between consecutive hops.
    min_hops: Minimum number of hops for a valid path (default: 2).
    max_path_depth: Maximum recursion depth for path length (default: 15).
    filter_subpaths: If True, filters out sub-paths of longer paths (default: True).

    Returns
    -------
    List of PathHop lists, each representing a reconstructed attack path.
    """
    log.info(
        "starting_path_reconstruction",
        max_gap_seconds=max_gap_seconds,
        min_hops=min_hops,
    )

    # 1. Identify all edges as seed candidates (allowing both benign and flagged edges)
    seeds: list[PathHop] = []
    for u, v, key, data in graph.edges(keys=True, data=True):
        ts = _parse_timestamp(data["timestamp"])
        hop = PathHop(
            event_id=str(key),
            src_entity=str(u),
            dst_entity=str(v),
            timestamp=ts,
            event_type=data.get("event_type", "other"),
            rule_match_ids=list(data.get("rule_match_ids") or []),
            anomaly_score=data.get("anomaly_score"),
            campaign_link_probability=1.0,  # seed has 1.0 probability
            transition_confidence=1.0,
        )
        seeds.append(hop)

    # Sort seeds chronologically
    seeds.sort(key=lambda hop: hop.timestamp)
    log.info("identified_seeds", seed_count=len(seeds))

    reconstructed_paths: list[list[PathHop]] = []

    def extend_path(current_path: list[PathHop], visited_nodes: set[str]) -> None:
        last_hop = current_path[-1]
        curr_node = last_hop.dst_entity

        # Check recursion depth safety cap
        if len(current_path) >= max_path_depth:
            reconstructed_paths.append(current_path)
            return

        # Get chronologically sorted outgoing edges
        outgoing_edges = get_outgoing_edges_sorted(graph, curr_node)
        extended = False

        for edge in outgoing_edges:
            next_node = edge["dst_entity"]

            # Condition (b): Loop avoidance - prevent immediate 2-node cycles (A -> B -> A) and self-loops
            if next_node == curr_node or next_node == last_hop.src_entity:
                continue

            # Condition (c): Time-respecting and temporal gap bound (Constraint 1)
            next_ts = _parse_timestamp(edge["timestamp"])
            if next_ts <= last_hop.timestamp:
                continue

            gap_seconds = (next_ts - last_hop.timestamp).total_seconds()
            if gap_seconds > max_gap_seconds:
                continue

            # Retrieve precomputed campaign link probability and transition confidence
            # Look up TransitionEdge from previous edge to this next edge
            k_A = last_hop.event_id
            k_B = edge["event_id"]

            # Find edge A's data in graph to get next_edge_links
            edge_A_data = graph[last_hop.src_entity][last_hop.dst_entity][k_A]
            next_edge_links = edge_A_data.get("next_edge_links", {})
            link_data = next_edge_links.get(k_B)

            if isinstance(link_data, dict):
                link_prob = float(link_data.get("campaign_link_probability", 0.50))
                trans_conf = float(link_data.get("transition_confidence", 0.50))
            else:
                # Fallback if link_data is a float or missing
                link_prob = float(link_data) if link_data is not None else 0.50
                trans_conf = float(edge.get("confidence_score", 0.50))

            # Valid extension found
            new_hop = PathHop(
                event_id=edge["event_id"],
                src_entity=edge["src_entity"],
                dst_entity=next_node,
                timestamp=next_ts,
                event_type=edge.get("event_type", "other"),
                rule_match_ids=list(edge.get("rule_match_ids") or []),
                anomaly_score=edge.get("anomaly_score"),
                campaign_link_probability=link_prob,
                transition_confidence=trans_conf,
            )

            extended = True
            extend_path(
                current_path + [new_hop],
                visited_nodes | {next_node},
            )

        if not extended:
            reconstructed_paths.append(current_path)

    # Begin DFS from each seed
    for seed in seeds:
        extend_path([seed], {seed.src_entity, seed.dst_entity})

    # Uniquify paths by event_id sequence to remove duplicates
    unique_paths: list[list[PathHop]] = []
    seen_signatures = set()
    for path in reconstructed_paths:
        if len(path) < min_hops:
            continue
        sig = ",".join(hop.event_id for hop in path)
        if sig not in seen_signatures:
            seen_signatures.add(sig)
            unique_paths.append(path)

    # Filter out sub-paths (subsequences) in favor of longer parent paths if requested
    if filter_subpaths:
        unique_paths.sort(key=len, reverse=True)
        final_paths: list[list[PathHop]] = []
        for path in unique_paths:
            path_sig = ",".join(hop.event_id for hop in path)
            is_subpath = False
            for existing in final_paths:
                existing_sig = ",".join(hop.event_id for hop in existing)
                if f",{path_sig}," in f",{existing_sig},":
                    is_subpath = True
                    break
            if not is_subpath:
                final_paths.append(path)
        result_paths = final_paths
    else:
        result_paths = unique_paths

    log.info(
        "path_reconstruction_completed",
        candidate_count=len(reconstructed_paths),
        unique_filtered_count=len(result_paths),
    )
    return result_paths
