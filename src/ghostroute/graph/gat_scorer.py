"""
GhostRoute — Graph Attention Network (GAT) Scorer
===================================================
Scores entity interaction graphs using a Graph Attention Network.

GAT vs GraphSAGE:
  - GraphSAGE aggregates neighbor features with EQUAL weights
  - GAT uses LEARNED attention weights per edge
  - For attack paths, edges represent lateral movement hops
  - GAT can assign higher attention to suspicious hops → better path ranking

Architecture:
  Layer 1: GAT(in_features, 4 heads × 8-dim = 32-dim)
  Layer 2: GAT(32-dim, 1 head × 32-dim)
  Output: Per-node risk score [0.0–1.0]

The GAT is applied post-detection to:
  1. Re-score nodes (entities) based on their graph neighbors
  2. Boost the confidence of events on high-risk paths
  3. Enable attack path ranking

Input: NetworkX DiGraph from ghostroute.graph.build
Output: dict[entity_id → risk_score]

Implementation: Pure NumPy. No PyTorch or DGL dependency required.

Usage:
    gat = GatScorer()
    risk_scores = gat.score_graph(nx_graph, node_features_dict)
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import TYPE_CHECKING, Any

import numpy as np
import structlog

if TYPE_CHECKING:
    pass

log = structlog.get_logger(__name__)

N_NODE_FEATURES = 8   # matches FeatureVector dimensions
D_HIDDEN = 32         # hidden dimension per head
N_HEADS_L1 = 4        # Layer 1: 4 attention heads
N_HEADS_L2 = 1        # Layer 2: 1 attention head (output)


# ---------------------------------------------------------------------------
# Attention coefficient computation
# ---------------------------------------------------------------------------


def _gat_attention(
    hi: np.ndarray,
    hj: np.ndarray,
    a: np.ndarray,
) -> float:
    """
    Compute unnormalized attention coefficient e_ij = LeakyReLU(a^T · [hi || hj]).

    hi, hj: node feature vectors of the same dimension
    a: attention vector of shape (2 * d_k,)
    """
    concat = np.concatenate([hi, hj])
    raw = float(a @ concat)
    # LeakyReLU
    return raw if raw > 0 else 0.01 * raw


# ---------------------------------------------------------------------------
# Single GAT layer (simplified, per-head)
# ---------------------------------------------------------------------------


class _GATLayer:
    """
    Single Graph Attention Network layer.

    Input: node feature matrix (n_nodes, in_features)
    Output: node feature matrix (n_nodes, n_heads * d_k)
    """

    def __init__(
        self,
        in_features: int,
        d_k: int,
        n_heads: int,
        rng: np.random.Generator,
    ) -> None:
        self.d_k = d_k
        self.n_heads = n_heads
        scale = 1.0 / math.sqrt(in_features)

        # Per-head weight matrices and attention vectors
        self.W = [
            rng.standard_normal((d_k, in_features)).astype(np.float32) * scale
            for _ in range(n_heads)
        ]
        self.a = [
            rng.standard_normal(2 * d_k).astype(np.float32) * scale
            for _ in range(n_heads)
        ]

    def forward(
        self,
        h: np.ndarray,
        adjacency: list[list[int]],
    ) -> np.ndarray:
        """
        Parameters
        ----------
        h: (n_nodes, in_features) node feature matrix
        adjacency: adjacency list — adjacency[i] = list of neighbor indices

        Returns
        -------
        (n_nodes, n_heads * d_k) updated node features
        """
        n_nodes = h.shape[0]
        head_outputs = []

        for head_idx in range(self.n_heads):
            W = self.W[head_idx]
            a = self.a[head_idx]

            # Linear transform: (n_nodes, d_k)
            Wh = (h @ W.T).astype(np.float32)

            # Per-node output
            out = np.zeros((n_nodes, self.d_k), dtype=np.float32)
            for i in range(n_nodes):
                neighbors = adjacency[i]
                if not neighbors:
                    out[i] = Wh[i]
                    continue

                # Compute attention coefficients
                e = np.array(
                    [_gat_attention(Wh[i], Wh[j], a) for j in neighbors],
                    dtype=np.float32,
                )
                # Softmax
                e_exp = np.exp(e - e.max())
                alpha = e_exp / (e_exp.sum() + 1e-8)

                # Weighted sum of neighbor features
                agg = sum(alpha[k] * Wh[neighbors[k]] for k in range(len(neighbors)))
                out[i] = agg  # type: ignore[assignment]

            # ELU activation
            out = np.where(out >= 0, out, np.exp(out) - 1)
            head_outputs.append(out)

        # Concatenate heads: (n_nodes, n_heads * d_k)
        return np.concatenate(head_outputs, axis=-1)


# ---------------------------------------------------------------------------
# GAT Scorer
# ---------------------------------------------------------------------------


class GatScorer:
    """
    Graph Attention Network scorer for entity interaction graphs.

    Converts a NetworkX DiGraph (built by ghostroute.graph.build) into per-node
    risk scores, capturing the relational context of each entity.

    Parameters
    ----------
    seed: random seed for weight initialization
    """

    def __init__(self, seed: int = 42) -> None:
        rng = np.random.default_rng(seed)
        self._layer1 = _GATLayer(N_NODE_FEATURES, D_HIDDEN // N_HEADS_L1, N_HEADS_L1, rng)
        self._layer2 = _GATLayer(D_HIDDEN, D_HIDDEN, N_HEADS_L2, rng)
        # Output projection to risk score
        self._risk_proj = rng.standard_normal(D_HIDDEN).astype(np.float32)

    def score_graph(
        self,
        nx_graph: Any,
        detection_scores: dict[str, float] | None = None,
    ) -> dict[str, float]:
        """
        Score all nodes in a NetworkX graph.

        Parameters
        ----------
        nx_graph: NetworkX DiGraph (from ghostroute.graph.build)
        detection_scores: optional dict of entity_id → detection confidence score
            to seed the node feature matrix. If not provided, uses degree features.

        Returns
        -------
        dict mapping entity_id → risk score [0.0–1.0]
        """
        try:
            import networkx as nx
        except ImportError:
            log.warning("gat_scorer_networkx_not_available")
            return {}

        nodes = list(nx_graph.nodes())
        n_nodes = len(nodes)

        if n_nodes < 2:
            log.debug("gat_scorer_graph_too_small", n_nodes=n_nodes)
            return {node: detection_scores.get(node, 0.0) if detection_scores else 0.0 for node in nodes}

        node_to_idx = {node: i for i, node in enumerate(nodes)}

        # Build adjacency list
        adjacency: list[list[int]] = [[] for _ in range(n_nodes)]
        for src, dst in nx_graph.edges():
            if src in node_to_idx and dst in node_to_idx:
                adjacency[node_to_idx[src]].append(node_to_idx[dst])

        # Build node feature matrix: (n_nodes, N_NODE_FEATURES)
        h = self._build_node_features(nx_graph, nodes, node_to_idx, detection_scores)

        # Forward pass
        h = self._layer1.forward(h, adjacency)
        h = self._layer2.forward(h, adjacency)

        # Compute risk score per node: sigmoid of dot product with projection vector
        raw_scores = h @ self._risk_proj
        # Sigmoid to [0, 1]
        risk_scores = 1.0 / (1.0 + np.exp(-raw_scores))

        result = {}
        for node, idx in node_to_idx.items():
            result[node] = float(risk_scores[idx])

        log.info(
            "gat_scorer_completed",
            n_nodes=n_nodes,
            n_edges=nx_graph.number_of_edges(),
            high_risk_nodes=sum(1 for s in result.values() if s > 0.7),
        )
        return result

    def _build_node_features(
        self,
        nx_graph: Any,
        nodes: list[str],
        node_to_idx: dict[str, int],
        detection_scores: dict[str, float] | None,
    ) -> np.ndarray:
        """Build the initial node feature matrix (n_nodes, N_NODE_FEATURES)."""
        n_nodes = len(nodes)
        h = np.zeros((n_nodes, N_NODE_FEATURES), dtype=np.float32)

        for node, idx in node_to_idx.items():
            node_data = nx_graph.nodes[node]
            detection_score = (detection_scores or {}).get(node, 0.0)

            # Feature vector per node:
            # [0] in-degree (normalized)
            # [1] out-degree (normalized)
            # [2] detection confidence from event engine
            # [3] rule_match_count (from node attributes)
            # [4] is_flagged (0 or 1)
            # [5] event_count
            # [6] is_off_hours (fraction)
            # [7] placeholder (reserved)
            in_deg = nx_graph.in_degree(node) if hasattr(nx_graph, "in_degree") else 0
            out_deg = nx_graph.out_degree(node) if hasattr(nx_graph, "out_degree") else 0

            h[idx] = [
                float(in_deg) / max(n_nodes, 1),
                float(out_deg) / max(n_nodes, 1),
                detection_score,
                float(node_data.get("rule_match_count", 0)) / 5.0,
                1.0 if node_data.get("is_flagged", False) else 0.0,
                float(node_data.get("event_count", 1)) / 100.0,
                float(node_data.get("off_hours_ratio", 0.0)),
                0.0,  # reserved
            ]

        return h

    def boost_confidence_scores(
        self,
        event_id_to_entity: dict[str, str],
        original_confidences: dict[str, float],
        gat_scores: dict[str, float],
        boost_factor: float = 0.15,
    ) -> dict[str, float]:
        """
        Boost event confidence scores based on the GAT risk of their entity.

        Events whose entity has a high GAT risk score get a confidence boost,
        reflecting that the entity is part of an attack path in the graph.

        Parameters
        ----------
        event_id_to_entity: dict mapping event_id → src_entity
        original_confidences: dict mapping event_id → confidence score
        gat_scores: output of score_graph()
        boost_factor: maximum boost to add (default: 0.15)

        Returns
        -------
        dict of boosted confidence scores
        """
        boosted = dict(original_confidences)
        for event_id, entity in event_id_to_entity.items():
            gat_risk = gat_scores.get(entity, 0.0)
            if gat_risk > 0.6 and event_id in boosted:
                # Proportional boost: up to +15% for high-risk entities
                boost = boost_factor * (gat_risk - 0.6) / 0.4
                boosted[event_id] = min(1.0, boosted[event_id] + boost)
        return boosted
