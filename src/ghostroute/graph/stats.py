"""
GhostRoute — Graph Structural Statistics
=========================================
Computes structural summary statistics and node fanout rankings.
"""

from __future__ import annotations

from typing import Any

import networkx as nx


def graph_summary(graph: nx.MultiDiGraph) -> dict[str, Any]:
    """
    Compute high-level structural statistics for a MultiDiGraph.

    Parameters
    ----------
    graph: nx.MultiDiGraph

    Returns
    -------
    Dictionary with keys:
      - 'node_count': Total number of distinct entity nodes.
      - 'edge_count': Total number of event edges.
      - 'flagged_edge_count': Number of edges annotated as flagged by detection rules/anomaly.
      - 'distinct_source_entities': Number of nodes with outgoing edges.
      - 'distinct_dest_entities': Number of nodes with incoming edges.
    """
    node_count = graph.number_of_nodes()
    edge_count = graph.number_of_edges()

    flagged_count = 0
    for _u, _v, _k, data in graph.edges(keys=True, data=True):
        if data.get("is_flagged", False):
            flagged_count += 1

    distinct_src = sum(1 for node in graph.nodes if graph.out_degree(node) > 0)
    distinct_dst = sum(1 for node in graph.nodes if graph.in_degree(node) > 0)

    return {
        "node_count": node_count,
        "edge_count": edge_count,
        "flagged_edge_count": flagged_count,
        "distinct_source_entities": distinct_src,
        "distinct_dest_entities": distinct_dst,
    }


def top_n_by_fanout(graph: nx.MultiDiGraph, n: int = 10) -> list[tuple[str, int]]:
    """
    Find top N source entity nodes ranked by distinct destination fanout.

    Parameters
    ----------
    graph: nx.MultiDiGraph
    n: Max number of top nodes to return (default: 10)

    Returns
    -------
    List of (node_name, fanout_count) tuples sorted descending by fanout.
    """
    fanout_list = []
    for node in graph.nodes:
        # successors(node) returns distinct target nodes reachable via outgoing edges
        distinct_targets = len(set(graph.successors(node)))
        if distinct_targets > 0:
            fanout_list.append((str(node), distinct_targets))

    # Sort by fanout descending, then by node name ascending
    fanout_list.sort(key=lambda item: (-item[1], item[0]))
    return fanout_list[:n]
