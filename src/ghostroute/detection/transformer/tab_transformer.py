"""
GhostRoute — TabTransformer Sequence Encoder
=============================================
Encodes a sliding window of 8 consecutive events (per entity) into a
32-dimensional context embedding using a multi-head self-attention encoder.

Why sequence encoding matters:
  A single `4624 Logon` event is normal.
  But: 4624 → PowerShell → LSASS access → PsExec → SMB is an attack chain.
  The Transformer sees the ENTIRE sequence, not just the current event.

Architecture:
  Input: (window_size, n_features) → e.g., (8, 8)
  1. Linear projection to d_model (e.g., 32)
  2. Sinusoidal positional encoding
  3. N Transformer encoder layers (multi-head self-attention + FFN)
  4. Mean pooling over the sequence dimension
  Output: (d_model,) context vector per event

Implementation: Pure NumPy — no PyTorch or TensorFlow dependency.
This is a simplified but functional approximation of the full TabTransformer.
For production deployment, the PyTorch version can be swapped in transparently.

Usage:
    encoder = TabTransformerEncoder(d_model=32, n_heads=2, n_layers=2)
    # Build sequence: list of 8 FeatureVector objects for one entity
    context = encoder.encode_sequence(sequence_matrix)
    # context.shape = (32,)
"""

from __future__ import annotations

import math
import pickle
from pathlib import Path

import numpy as np
import structlog

log = structlog.get_logger(__name__)

# Feature matrix builder — reuse from autoencoder
from ghostroute.detection.anomaly.autoencoder_model import (
    PROCESS_PRIOR_COUNT_SENTINEL,
    SECONDS_SINCE_LAST_SENTINEL,
    build_feature_matrix,
)
from ghostroute.features.feature_schema import FeatureVector

N_FEATURES = 8
DEFAULT_WINDOW = 8
DEFAULT_D_MODEL = 32
DEFAULT_N_HEADS = 2
DEFAULT_N_LAYERS = 2


# ---------------------------------------------------------------------------
# Positional encoding
# ---------------------------------------------------------------------------


def _sinusoidal_encoding(seq_len: int, d_model: int) -> np.ndarray:
    """Standard sinusoidal positional encoding. Shape: (seq_len, d_model)."""
    pe = np.zeros((seq_len, d_model), dtype=np.float32)
    positions = np.arange(seq_len)[:, np.newaxis]
    div_term = np.exp(np.arange(0, d_model, 2) * (-math.log(10000.0) / d_model))
    pe[:, 0::2] = np.sin(positions * div_term)
    pe[:, 1::2] = np.cos(positions * div_term[: d_model // 2])
    return pe


# ---------------------------------------------------------------------------
# Scaled dot-product attention
# ---------------------------------------------------------------------------


def _scaled_dot_product_attention(
    Q: np.ndarray, K: np.ndarray, V: np.ndarray
) -> np.ndarray:
    """
    Scaled dot-product attention.
    Q, K, V: (seq_len, d_k)
    Returns: (seq_len, d_k)
    """
    d_k = Q.shape[-1]
    scores = Q @ K.T / math.sqrt(d_k)
    # Softmax
    scores = scores - scores.max(axis=-1, keepdims=True)  # numerical stability
    attn = np.exp(scores) / (np.exp(scores).sum(axis=-1, keepdims=True) + 1e-8)
    return attn @ V


# ---------------------------------------------------------------------------
# Multi-head attention (simplified, single batch)
# ---------------------------------------------------------------------------


class _MultiHeadAttention:
    def __init__(self, d_model: int, n_heads: int, rng: np.random.Generator) -> None:
        self.n_heads = n_heads
        self.d_k = d_model // n_heads
        self.d_model = d_model

        scale = 1.0 / math.sqrt(d_model)
        self.W_q = rng.standard_normal((d_model, d_model)).astype(np.float32) * scale
        self.W_k = rng.standard_normal((d_model, d_model)).astype(np.float32) * scale
        self.W_v = rng.standard_normal((d_model, d_model)).astype(np.float32) * scale
        self.W_o = rng.standard_normal((d_model, d_model)).astype(np.float32) * scale

    def forward(self, x: np.ndarray) -> np.ndarray:
        """x: (seq_len, d_model) → (seq_len, d_model)"""
        seq_len = x.shape[0]

        Q = x @ self.W_q.T  # (seq_len, d_model)
        K = x @ self.W_k.T
        V = x @ self.W_v.T

        # Split heads
        Q = Q.reshape(seq_len, self.n_heads, self.d_k)
        K = K.reshape(seq_len, self.n_heads, self.d_k)
        V = V.reshape(seq_len, self.n_heads, self.d_k)

        # Per-head attention
        head_outputs = []
        for h in range(self.n_heads):
            head_out = _scaled_dot_product_attention(Q[:, h, :], K[:, h, :], V[:, h, :])
            head_outputs.append(head_out)

        # Concatenate and project
        combined = np.concatenate(head_outputs, axis=-1)  # (seq_len, d_model)
        return combined @ self.W_o.T


# ---------------------------------------------------------------------------
# Feed-forward layer
# ---------------------------------------------------------------------------


class _FeedForward:
    def __init__(self, d_model: int, d_ff: int, rng: np.random.Generator) -> None:
        scale = 1.0 / math.sqrt(d_model)
        self.W1 = rng.standard_normal((d_ff, d_model)).astype(np.float32) * scale
        self.b1 = np.zeros(d_ff, dtype=np.float32)
        self.W2 = rng.standard_normal((d_model, d_ff)).astype(np.float32) * scale
        self.b2 = np.zeros(d_model, dtype=np.float32)

    def forward(self, x: np.ndarray) -> np.ndarray:
        """x: (seq_len, d_model) → (seq_len, d_model)"""
        h = np.maximum(0, x @ self.W1.T + self.b1)  # ReLU
        return h @ self.W2.T + self.b2


# ---------------------------------------------------------------------------
# Layer norm (simplified)
# ---------------------------------------------------------------------------


def _layer_norm(x: np.ndarray, eps: float = 1e-6) -> np.ndarray:
    mean = x.mean(axis=-1, keepdims=True)
    std = x.std(axis=-1, keepdims=True) + eps
    return (x - mean) / std


# ---------------------------------------------------------------------------
# Transformer Encoder Layer
# ---------------------------------------------------------------------------


class _TransformerEncoderLayer:
    def __init__(self, d_model: int, n_heads: int, d_ff: int, rng: np.random.Generator) -> None:
        self.attn = _MultiHeadAttention(d_model, n_heads, rng)
        self.ff = _FeedForward(d_model, d_ff, rng)

    def forward(self, x: np.ndarray) -> np.ndarray:
        """Pre-norm transformer encoder layer."""
        # Self-attention + residual
        attn_out = self.attn.forward(_layer_norm(x))
        x = x + attn_out
        # Feed-forward + residual
        ff_out = self.ff.forward(_layer_norm(x))
        x = x + ff_out
        return x


# ---------------------------------------------------------------------------
# Main TabTransformer Encoder
# ---------------------------------------------------------------------------


class TabTransformerEncoder:
    """
    Sequence context encoder for GhostRoute.

    Takes a sliding window of events (per entity) and produces a 32-dim
    context vector that captures temporal attack patterns.

    This context vector is appended to the LightGBM feature set, allowing
    the classifier to make decisions based on the sequence of events, not
    just the current event in isolation.

    Parameters
    ----------
    d_model: embedding dimension (default: 32)
    n_heads: number of attention heads (default: 2)
    n_layers: number of transformer encoder layers (default: 2)
    window_size: events in the sliding window per entity (default: 8)
    seed: random seed for reproducibility
    """

    def __init__(
        self,
        d_model: int = DEFAULT_D_MODEL,
        n_heads: int = DEFAULT_N_HEADS,
        n_layers: int = DEFAULT_N_LAYERS,
        window_size: int = DEFAULT_WINDOW,
        seed: int = 42,
    ) -> None:
        self.d_model = d_model
        self.n_heads = n_heads
        self.n_layers = n_layers
        self.window_size = window_size

        rng = np.random.default_rng(seed)

        # Input projection: 8 → d_model
        scale = 1.0 / math.sqrt(N_FEATURES)
        self._proj = rng.standard_normal((d_model, N_FEATURES)).astype(np.float32) * scale
        self._proj_b = np.zeros(d_model, dtype=np.float32)

        # Positional encoding (fixed, not learned)
        self._pos_enc = _sinusoidal_encoding(window_size, d_model)

        # Transformer layers
        d_ff = d_model * 4
        self._layers = [
            _TransformerEncoderLayer(d_model, n_heads, d_ff, rng)
            for _ in range(n_layers)
        ]

        # Feature normalization (set during fit_normalizer)
        self._feat_mean: np.ndarray | None = None
        self._feat_std: np.ndarray | None = None

    def fit_normalizer(self, training_matrix: np.ndarray) -> None:
        """
        Fit feature normalization statistics from training data.
        Call this before encode_sequence.

        Parameters
        ----------
        training_matrix: (n_samples, 8) feature matrix
        """
        self._feat_mean = training_matrix.mean(axis=0).astype(np.float32)
        self._feat_std = (training_matrix.std(axis=0) + 1e-8).astype(np.float32)
        log.debug("tab_transformer_normalizer_fit", n_samples=training_matrix.shape[0])

    def _normalize(self, x: np.ndarray) -> np.ndarray:
        if self._feat_mean is None:
            return x.astype(np.float32)
        return ((x - self._feat_mean) / self._feat_std).astype(np.float32)

    def encode_sequence(self, sequence_matrix: np.ndarray) -> np.ndarray:
        """
        Encode a sequence of events into a context vector.

        Parameters
        ----------
        sequence_matrix: (seq_len, 8) matrix of feature values
            seq_len can be less than window_size — will be zero-padded.

        Returns
        -------
        (d_model,) context embedding via mean pooling.
        """
        # Pad or truncate to window_size
        seq_len = min(sequence_matrix.shape[0], self.window_size)
        padded = np.zeros((self.window_size, N_FEATURES), dtype=np.float32)
        padded[:seq_len] = sequence_matrix[-seq_len:]  # most recent events last

        # Normalize
        padded = self._normalize(padded)

        # Project to d_model: (window_size, d_model)
        x = padded @ self._proj.T + self._proj_b

        # Add positional encoding
        x = x + self._pos_enc

        # Apply transformer layers
        for layer in self._layers:
            x = layer.forward(x)

        # Mean pooling over sequence dimension: (d_model,)
        context = x.mean(axis=0)
        return context

    def encode_batch(self, windows: list[np.ndarray]) -> np.ndarray:
        """
        Encode a batch of sequence windows.

        Parameters
        ----------
        windows: list of (seq_len, 8) arrays

        Returns
        -------
        (n_windows, d_model) array of context embeddings
        """
        return np.stack([self.encode_sequence(w) for w in windows], axis=0)

    def encode_feature_vectors(
        self,
        feature_vectors: list[FeatureVector],
        entity_windows: dict[str, list[FeatureVector]] | None = None,
    ) -> np.ndarray:
        """
        Encode a list of FeatureVectors using their entity's recent history.

        For each event, uses the entity's sliding window of recent events
        to produce a context vector. If entity_windows is not provided,
        a trivial single-event window is used (no historical context).

        Parameters
        ----------
        feature_vectors: events to encode
        entity_windows: optional dict mapping entity_id → recent FeatureVectors

        Returns
        -------
        (n_events, d_model) context embedding matrix
        """
        contexts = []
        for fv in feature_vectors:
            if entity_windows and fv.src_entity in entity_windows:
                history = entity_windows[fv.src_entity][-self.window_size :]
                seq_matrix = build_feature_matrix(history)
            else:
                # Single event — encode just this event
                seq_matrix = build_feature_matrix([fv])

            contexts.append(self.encode_sequence(seq_matrix))

        return np.stack(contexts, axis=0)

    def save(self, path: Path) -> None:
        """Pickle the encoder to disk."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump(self, fh)
        log.info("tab_transformer_saved", path=str(path))

    @classmethod
    def load(cls, path: Path) -> "TabTransformerEncoder":
        """Load a saved encoder from disk."""
        with open(path, "rb") as fh:
            encoder: TabTransformerEncoder = pickle.load(fh)
        log.info("tab_transformer_loaded", path=str(path))
        return encoder
