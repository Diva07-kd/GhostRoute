"""
GhostRoute — Vector Database & Incident Similarity Search Engine
================================================================
Stores high-dimensional context embeddings (e.g. TabTransformer 32-dim vectors or
AutoEncoder latent vectors) and metadata to enable:
  1. Cosine similarity $k$-NN search ("Find top 3 past incidents matching this event").
  2. Threat Campaign Clustering (unsupervised grouping of similar attack vectors).
  3. Persistent storage & load.

Implementation: Pure NumPy cosine similarity index for zero heavy C-dependency issues.
"""

from __future__ import annotations

import pickle
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import structlog

log = structlog.get_logger(__name__)


@dataclass
class VectorSearchResult:
    """Result item returned by VectorStore.search_similar()."""

    event_id: str
    similarity: float  # Cosine similarity in [0.0, 1.0]
    metadata: dict[str, Any] = field(default_factory=dict)


class VectorStore:
    """
    High-dimensional vector store for event context embeddings.

    Parameters
    ----------
    dimension: int — dimension of vectors (default: 32 for TabTransformer)
    """

    def __init__(self, dimension: int = 32) -> None:
        self.dimension = dimension
        self.event_ids: list[str] = []
        self.vectors: list[np.ndarray] = []
        self.metadata_store: list[dict[str, Any]] = []

    def add_vector(
        self,
        event_id: str,
        vector: np.ndarray,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """
        Insert a vector into the index.

        Parameters
        ----------
        event_id: unique event identifier
        vector: 1D numpy array of shape (dimension,)
        metadata: dictionary of event attributes
        """
        arr = np.asarray(vector, dtype=np.float32).ravel()
        if arr.shape[0] != self.dimension:
            # Pad or truncate if dimension differs
            padded = np.zeros(self.dimension, dtype=np.float32)
            length = min(arr.shape[0], self.dimension)
            padded[:length] = arr[:length]
            arr = padded

        # Normalize vector for cosine distance
        norm = np.linalg.norm(arr)
        if norm > 1e-8:
            arr = arr / norm

        self.event_ids.append(event_id)
        self.vectors.append(arr)
        self.metadata_store.append(metadata or {})

    def search_similar(
        self,
        query_vector: np.ndarray,
        top_k: int = 5,
        min_similarity: float = 0.0,
    ) -> list[VectorSearchResult]:
        """
        Find top_k nearest vectors by cosine similarity.

        Parameters
        ----------
        query_vector: 1D vector of query embedding
        top_k: max results to return
        min_similarity: minimum cosine threshold

        Returns
        -------
        List of VectorSearchResult objects sorted by similarity descending.
        """
        if not self.vectors:
            return []

        q = np.asarray(query_vector, dtype=np.float32).ravel()
        if q.shape[0] != self.dimension:
            padded = np.zeros(self.dimension, dtype=np.float32)
            length = min(q.shape[0], self.dimension)
            padded[:length] = q[:length]
            q = padded

        norm = np.linalg.norm(q)
        if norm > 1e-8:
            q = q / norm

        # Matrix dot product against all stored unit vectors
        matrix = np.stack(self.vectors, axis=0)  # (n_samples, dimension)
        similarities = matrix @ q                 # (n_samples,)

        # Sort descending
        indices = np.argsort(-similarities)

        results = []
        for idx in indices:
            sim = float(similarities[idx])
            if sim < min_similarity:
                break
            results.append(
                VectorSearchResult(
                    event_id=self.event_ids[idx],
                    similarity=max(0.0, min(1.0, sim)),
                    metadata=self.metadata_store[idx],
                )
            )
            if len(results) >= top_k:
                break

        return results

    def cluster_campaigns(self, similarity_threshold: float = 0.85) -> list[list[str]]:
        """
        Group stored vectors into threat campaign clusters based on vector closeness.

        Returns list of clusters (each cluster is a list of event_ids).
        """
        if not self.vectors:
            return []

        matrix = np.stack(self.vectors, axis=0)
        sim_matrix = matrix @ matrix.T

        visited = set()
        clusters = []

        for i in range(len(self.event_ids)):
            if i in visited:
                continue
            cluster = [self.event_ids[i]]
            visited.add(i)

            for j in range(i + 1, len(self.event_ids)):
                if j not in visited and sim_matrix[i, j] >= similarity_threshold:
                    cluster.append(self.event_ids[j])
                    visited.add(j)

            clusters.append(cluster)

        log.info("campaign_clustering_completed", n_clusters=len(clusters))
        return clusters

    def save(self, path: Path) -> None:
        """Persist vector store to disk."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump(self, fh)
        log.info("vector_store_saved", path=str(path), n_vectors=len(self.vectors))

    @classmethod
    def load(cls, path: Path) -> VectorStore:
        """Load vector store from disk."""
        with open(path, "rb") as fh:
            store: VectorStore = pickle.load(fh)
        log.info("vector_store_loaded", path=str(path), n_vectors=len(store.vectors))
        return store
