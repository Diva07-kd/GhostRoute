"""
Unit tests for GhostRoute VectorStore engine.
"""

from pathlib import Path

import numpy as np

from ghostroute.vectors.vector_store import VectorStore


def test_vector_store_add_and_search() -> None:
    store = VectorStore(dimension=4)

    vec_a = np.array([1.0, 0.0, 0.0, 0.0])
    vec_b = np.array([0.9, 0.1, 0.0, 0.0])
    vec_c = np.array([0.0, 0.0, 1.0, 0.0])

    store.add_vector("evt-1", vec_a, {"technique": "T1059"})
    store.add_vector("evt-2", vec_b, {"technique": "T1059"})
    store.add_vector("evt-3", vec_c, {"technique": "T1021"})

    # Query with vector close to vec_a
    results = store.search_similar(vec_a, top_k=2)

    assert len(results) == 2
    assert results[0].event_id == "evt-1"
    assert results[0].similarity > 0.99
    assert results[1].event_id == "evt-2"


def test_vector_store_campaign_clustering() -> None:
    store = VectorStore(dimension=4)

    store.add_vector("e1", np.array([1.0, 0.0, 0.0, 0.0]))
    store.add_vector("e2", np.array([0.99, 0.01, 0.0, 0.0]))
    store.add_vector("e3", np.array([0.0, 0.0, 0.0, 1.0]))

    clusters = store.cluster_campaigns(similarity_threshold=0.9)

    assert len(clusters) == 2
    # e1 and e2 should be clustered together
    assert "e1" in clusters[0] and "e2" in clusters[0]
    assert "e3" in clusters[1]


def test_vector_store_save_load(tmp_path: Path) -> None:
    store = VectorStore(dimension=4)
    store.add_vector("evt-x", np.array([0.5, 0.5, 0.0, 0.0]))

    save_path = tmp_path / "vectors.pkl"
    store.save(save_path)

    loaded = VectorStore.load(save_path)
    assert len(loaded.vectors) == 1
    assert loaded.event_ids[0] == "evt-x"
