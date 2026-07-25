"""
GhostRoute — Graph Temporal Query Helpers
==========================================
Provides efficient, time-ordered edge read queries on MultiDiGraph structures.
Constraint 3: Every node must expose its edges in temporal order ascending.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import networkx as nx


def _parse_timestamp(ts_val: str | datetime) -> datetime:
    if isinstance(ts_val, datetime):
        return ts_val
    return datetime.fromisoformat(ts_val)


def get_outgoing_edges_sorted(graph: nx.MultiDiGraph, node: str) -> list[dict[str, Any]]:
    """
    Get all outgoing edges from a node, sorted by timestamp ascending.

    Parameters
    ----------
    graph: nx.MultiDiGraph
    node: Entity node name

    Returns
    -------
    List of edge attribute dictionaries sorted by timestamp ascending.
    """
    if not graph.has_node(node):
        return []

    outgoing_edges = []
    # in MultiDiGraph, out_edges(node, keys=True, data=True) returns (u, v, key, data)
    for u, v, _key, data in graph.out_edges(node, keys=True, data=True):
        edge_dict = dict(data)
        edge_dict["src_entity"] = u
        edge_dict["dst_entity"] = v
        outgoing_edges.append(edge_dict)

    outgoing_edges.sort(key=lambda e: _parse_timestamp(e["timestamp"]))
    return outgoing_edges


def get_incoming_edges_sorted(graph: nx.MultiDiGraph, node: str) -> list[dict[str, Any]]:
    """
    Get all incoming edges to a node, sorted by timestamp ascending.

    Parameters
    ----------
    graph: nx.MultiDiGraph
    node: Entity node name

    Returns
    -------
    List of edge attribute dictionaries sorted by timestamp ascending.
    """
    if not graph.has_node(node):
        return []

    incoming_edges = []
    for u, v, _key, data in graph.in_edges(node, keys=True, data=True):
        edge_dict = dict(data)
        edge_dict["src_entity"] = u
        edge_dict["dst_entity"] = v
        incoming_edges.append(edge_dict)

    incoming_edges.sort(key=lambda e: _parse_timestamp(e["timestamp"]))
    return incoming_edges


def get_edges_in_time_window(
    graph: nx.MultiDiGraph,
    start: datetime | str,
    end: datetime | str,
) -> list[dict[str, Any]]:
    """
    Get all edges across the graph that fell within a time window [start, end].

    Parameters
    ----------
    graph: nx.MultiDiGraph
    start: Start timestamp (iso string or datetime)
    end: End timestamp (iso string or datetime)

    Returns
    -------
    List of edge attribute dictionaries in the window, sorted by timestamp ascending.
    """
    dt_start = _parse_timestamp(start)
    dt_end = _parse_timestamp(end)

    matching_edges = []
    for u, v, _key, data in graph.edges(keys=True, data=True):
        ts = _parse_timestamp(data["timestamp"])
        if dt_start <= ts <= dt_end:
            edge_dict = dict(data)
            edge_dict["src_entity"] = u
            edge_dict["dst_entity"] = v
            matching_edges.append(edge_dict)

    matching_edges.sort(key=lambda e: _parse_timestamp(e["timestamp"]))
    return matching_edges
