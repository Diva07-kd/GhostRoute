"""
GhostRoute — Graph Node-Link Persistence
=========================================
Saves and loads MultiDiGraph instances to/from plain JSON format
using networkx.readwrite.json_graph node-link data.
"""

from __future__ import annotations

import json
from pathlib import Path

import networkx as nx
import structlog

log = structlog.get_logger(__name__)


def save_graph(graph: nx.MultiDiGraph, path: Path | str) -> None:
    """
    Save a MultiDiGraph to a JSON file using node-link format.

    Parameters
    ----------
    graph: nx.MultiDiGraph to save.
    path: Target file path (.json).
    """
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)

    data = nx.node_link_data(graph)

    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    log.info(
        "graph_saved",
        path=str(file_path),
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
    )


def load_graph(path: Path | str) -> nx.MultiDiGraph:
    """
    Load a MultiDiGraph from a JSON node-link file.

    Parameters
    ----------
    path: Path to the saved JSON graph file.

    Returns
    -------
    Reconstructed nx.MultiDiGraph instance.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Graph file not found: {file_path}")

    with open(file_path, encoding="utf-8") as f:
        data = json.load(f)

    # Reconstruct graph using networkx node_link_graph
    graph = nx.node_link_graph(data, multigraph=True)

    log.info(
        "graph_loaded",
        path=str(file_path),
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
    )
    return graph
