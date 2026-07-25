"""
GhostRoute — Graph Feature Extraction (Phase 2)
=================================================
Extracts topology-aware structural features causally from the running graph.
"""

from __future__ import annotations

from typing import Any

import networkx as nx

from ghostroute.schema.canonical_event import CanonicalEvent


def extract_graph_features(event: CanonicalEvent, store: Any) -> dict[str, Any]:
    """
    Extract graph-structural features from the store's running graph.
    All calculations are fully causal since the graph only contains past events.
    """
    g = store.running_graph
    src = event.src_entity
    dst = event.dst_entity

    # Defaults
    host_deg = 0
    in_deg = 0
    out_deg = 0
    betweenness = 0.0
    closeness = 0.0
    pr_val = 0.0
    rank = 0
    shared = 0
    jaccard = 0.0
    dist = -1
    common_parents = 0
    revisit = store.get_pair_count(src, dst)
    pivot = 0.0
    community = 0
    bridge = 0.0

    if g.has_node(src):
        # Degrees
        host_deg = g.degree(src)
        in_deg = g.in_degree(src) if hasattr(g, "in_degree") else 0
        out_deg = g.out_degree(src) if hasattr(g, "out_degree") else 0

        # Centrality & PageRank
        try:
            closeness = nx.closeness_centrality(g, u=src)
        except Exception:
            closeness = 0.0

        if g.number_of_nodes() > 1:
            try:
                # Compute betweenness and PageRank
                bet_dict = nx.betweenness_centrality(g)
                betweenness = float(bet_dict.get(src, 0.0))
                bridge = betweenness  # betweenness serves as bridge node score

                pr_dict = nx.pagerank(g, alpha=0.85, max_iter=100)
                pr_val = float(pr_dict.get(src, 0.0))

                # PageRank rank
                sorted_pr = sorted(pr_dict.items(), key=lambda x: x[1], reverse=True)
                for idx, (node, _) in enumerate(sorted_pr):
                    if node == src:
                        rank = idx + 1
                        break
            except Exception:
                pass

        # Pivot score: combination of out-degree and PageRank
        pivot = float(out_deg) + pr_val * 100.0

    # Relationship features if destination is present
    if dst is not None and g.has_node(src) and g.has_node(dst):
        try:
            # Convert to undirected for neighbor / distance calculations
            undir = g.to_undirected()
            src_neighbors = set(undir.neighbors(src))
            dst_neighbors = set(undir.neighbors(dst))

            # Shared neighbors
            shared = len(src_neighbors & dst_neighbors)

            # Jaccard Similarity
            union_len = len(src_neighbors | dst_neighbors)
            jaccard = float(shared) / union_len if union_len > 0 else 0.0

            # Shortest Path Distance
            if nx.has_path(g, src, dst):
                dist = nx.shortest_path_length(g, source=src, target=dst)
        except Exception:
            pass

        # Common parent hosts (nodes that have outgoing links to both src and dst)
        try:
            src_preds = set(g.predecessors(src))
            dst_preds = set(g.predecessors(dst))
            common_parents = len(src_preds & dst_preds)
        except Exception:
            pass

    # Community membership (simplistic connected component partition)
    try:
        components = list(nx.weakly_connected_components(g))
        for comp_idx, comp in enumerate(components):
            if src in comp:
                community = comp_idx
                break
    except Exception:
        pass

    return {
        "host_degree": host_deg,
        "host_in_degree": in_deg,
        "host_out_degree": out_deg,
        "betweenness_centrality": betweenness,
        "closeness_centrality": closeness,
        "pagerank": pr_val,
        "host_centrality_rank": rank,
        "shared_neighbors": shared,
        "jaccard_similarity": jaccard,
        "graph_distance": dist,
        "common_parent_hosts": common_parents,
        "entity_revisit_count": revisit,
        "pivot_host_score": pivot,
        "community_membership": community,
        "bridge_node_score": bridge,
    }
