"""
GhostRoute — Dynamic Temporal Graph Attention Network (T-GAT)
==============================================================
Extends Graph Attention Networks by incorporating temporal edge dynamics.

Lateral movement in enterprise networks unfolds over time. Hops occurring in
rapid succession (e.g., U1 -> H1 -> H2 within 5 minutes) represent a high-risk
attack chain, whereas the same hops over 7 days represent routine access.

Temporal Attention Equation:
    e_ij(t) = LeakyReLU(a^T [W h_i || W h_j]) * exp(-lambda * delta_t_ij / 3600)
    alpha_ij = Softmax_j(e_ij(t))
    h_i' = ELU(sum_j alpha_ij * W h_j)

Where:
  - delta_t_ij = |timestamp(j) - timestamp(i)| in seconds
  - lambda = exponential time decay rate (default: 0.5)

Input: NetworkX DiGraph or MultiDiGraph with edge timestamp attributes
Output: dict[entity_id -> temporal_risk_score]
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any

import numpy as np
import structlog

from ghostroute.graph.gat_scorer import N_NODE_FEATURES, _gat_attention

log = structlog.get_logger(__name__)

D_HIDDEN = 32
N_HEADS_L1 = 4
N_HEADS_L2 = 1


def _parse_timestamp(t: Any) -> datetime | float | None:
    """Parse string ISO timestamps, datetimes, or numbers safely."""
    if t is None:
        return None
    if isinstance(t, (datetime, int, float)):
        return t
    if isinstance(t, str):
        try:
            return datetime.fromisoformat(t)
        except Exception:
            return None
    return None


def _compute_temporal_decay(
    t1: Any,
    t2: Any,
    decay_rate: float = 0.5,
) -> float:
    """
    Compute exponential temporal decay weight between two events.

    Decay weight = exp(-decay_rate * delta_hours)
    Same time -> weight = 1.0
    1 hour gap (decay=0.5) -> weight = exp(-0.5) ≈ 0.606
    24 hour gap -> weight = exp(-12) ≈ 0.000006
    """
    p1 = _parse_timestamp(t1)
    p2 = _parse_timestamp(t2)

    if p1 is None or p2 is None:
        return 1.0  # default neutral temporal weight if timestamps missing

    if isinstance(p1, datetime) and isinstance(p2, datetime):
        delta_sec = abs((p2 - p1).total_seconds())
    elif isinstance(p1, (int, float)) and isinstance(p2, (int, float)):
        delta_sec = abs(float(p2) - float(p1))
    else:
        return 1.0

    delta_hours = delta_sec / 3600.0
    return float(math.exp(-decay_rate * delta_hours))


class _TemporalGATLayer:
    """
    Single Layer of Temporal Graph Attention Network.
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
        edge_temporal_weights: dict[tuple[int, int], float],
    ) -> np.ndarray:
        n_nodes = h.shape[0]
        head_outputs = []

        for head_idx in range(self.n_heads):
            W = self.W[head_idx]
            a = self.a[head_idx]

            Wh = (h @ W.T).astype(np.float32)
            out = np.zeros((n_nodes, self.d_k), dtype=np.float32)

            for i in range(n_nodes):
                neighbors = adjacency[i]
                if not neighbors:
                    out[i] = Wh[i]
                    continue

                # Compute temporal attention coefficients
                e = []
                for j in neighbors:
                    base_attn = _gat_attention(Wh[i], Wh[j], a)
                    t_weight = edge_temporal_weights.get((i, j), 1.0)
                    e.append(base_attn * t_weight)

                e_arr = np.array(e, dtype=np.float32)
                e_exp = np.exp(e_arr - e_arr.max())
                alpha = e_exp / (e_exp.sum() + 1e-8)

                agg = sum(alpha[k] * Wh[neighbors[k]] for k in range(len(neighbors)))
                out[i] = agg  # type: ignore[assignment]

            # ELU activation
            out = np.where(out >= 0, out, np.exp(out) - 1)
            head_outputs.append(out)

        return np.concatenate(head_outputs, axis=-1)


class TemporalGatScorer:
    """
    Dynamic Temporal Graph Attention Network Scorer.

    Parameters
    ----------
    decay_rate: float — temporal decay exponential factor (default: 0.5)
    seed: int — random seed for weight initialization
    """

    def __init__(self, decay_rate: float = 0.5, seed: int = 42) -> None:
        self.decay_rate = decay_rate
        rng = np.random.default_rng(seed)
        self._layer1 = _TemporalGATLayer(
            N_NODE_FEATURES, D_HIDDEN // N_HEADS_L1, N_HEADS_L1, rng
        )
        self._layer2 = _TemporalGATLayer(D_HIDDEN, D_HIDDEN, N_HEADS_L2, rng)
        self._risk_proj = rng.standard_normal(D_HIDDEN).astype(np.float32)

    def score_temporal_graph(
        self,
        nx_graph: Any,
        detection_scores: dict[str, float] | None = None,
        edge_timestamps: dict[tuple[str, str], Any] | None = None,
    ) -> dict[str, float]:
        """
        Score nodes in a NetworkX graph with temporal edge decay.

        Parameters
        ----------
        nx_graph: NetworkX DiGraph or MultiDiGraph
        detection_scores: dict entity_id -> baseline detection confidence
        edge_timestamps: dict (src, dst) -> datetime, ISO string, or unix timestamp

        Returns
        -------
        dict mapping entity_id -> temporal risk score [0.0–1.0]
        """
        nodes = list(nx_graph.nodes())
        n_nodes = len(nodes)

        if n_nodes < 2:
            return {
                node: detection_scores.get(node, 0.0) if detection_scores else 0.0
                for node in nodes
            }

        node_to_idx = {node: i for i, node in enumerate(nodes)}

        # Build adjacency & temporal weights
        adjacency: list[list[int]] = [[] for _ in range(n_nodes)]
        edge_temporal_weights: dict[tuple[int, int], float] = {}

        edges_iter = (
            nx_graph.edges(data=True)
            if not getattr(nx_graph, "is_multigraph", lambda: False)()
            else [
                (u, v, data)
                for u, v, _k, data in nx_graph.edges(keys=True, data=True)
            ]
        )

        for src, dst, edge_data in edges_iter:
            if src in node_to_idx and dst in node_to_idx:
                i = node_to_idx[src]
                j = node_to_idx[dst]
                if j not in adjacency[i]:
                    adjacency[i].append(j)

                t_src = (
                    edge_timestamps.get((src, dst))
                    if edge_timestamps
                    else edge_data.get("timestamp")
                )
                t_dst = edge_data.get("target_timestamp") or t_src

                w_temp = _compute_temporal_decay(t_src, t_dst, self.decay_rate)
                # Keep max temporal weight for multi-edges between same pair
                prev = edge_temporal_weights.get((i, j), 0.0)
                edge_temporal_weights[(i, j)] = max(prev, w_temp)

        # Build initial feature matrix
        h = np.zeros((n_nodes, N_NODE_FEATURES), dtype=np.float32)
        for node, idx in node_to_idx.items():
            node_data = nx_graph.nodes[node]
            det_score = (detection_scores or {}).get(node, 0.0)
            in_deg = nx_graph.in_degree(node) if hasattr(nx_graph, "in_degree") else 0
            out_deg = (
                nx_graph.out_degree(node) if hasattr(nx_graph, "out_degree") else 0
            )

            h[idx] = [
                float(in_deg) / max(n_nodes, 1),
                float(out_deg) / max(n_nodes, 1),
                det_score,
                float(node_data.get("rule_match_count", 0)) / 5.0,
                1.0 if node_data.get("is_flagged", False) else 0.0,
                float(node_data.get("event_count", 1)) / 100.0,
                float(node_data.get("off_hours_ratio", 0.0)),
                0.0,
            ]

        # Forward pass through temporal GAT layers
        h = self._layer1.forward(h, adjacency, edge_temporal_weights)
        h = self._layer2.forward(h, adjacency, edge_temporal_weights)

        # Compute risk score via sigmoid
        raw_scores = h @ self._risk_proj
        risk_scores = 1.0 / (1.0 + np.exp(-raw_scores))

        result = {}
        for node, idx in node_to_idx.items():
            result[node] = float(risk_scores[idx])

        log.info(
            "tgat_scoring_completed",
            n_nodes=n_nodes,
            high_risk_count=sum(1 for s in result.values() if s >= 0.7),
        )
        return result
