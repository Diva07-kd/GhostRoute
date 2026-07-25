"""
Unit tests for large-scale graph construction, path reconstruction, and stability checks.
"""

from __future__ import annotations

from evaluation.enterprise_noise_generator import EnterpriseNoiseGenerator
from ghostroute.graph.build import build_graph
from ghostroute.reconstruction.reconstruct import reconstruct_attack_paths


def test_large_graph_reconstruction():
    generator = EnterpriseNoiseGenerator()
    events = generator.generate_noise_stream(2000, attack_ratio=0.01)

    # Compile graph
    graph = build_graph(events)
    assert graph.number_of_nodes() > 0

    # Run path reconstruction
    paths = reconstruct_attack_paths(graph, max_gap_seconds=300)
    # The reconstruction should run successfully and return ranked paths
    assert len(paths) <= 5
