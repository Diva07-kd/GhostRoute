"""
Unit tests for scalability and load profiling.
"""

from __future__ import annotations

from evaluation.scalability_benchmark import run_scalability_experiment


def test_scalability_benchmark_run():
    sizes = [500, 1000]
    results = run_scalability_experiment(sizes)

    assert "500" in results
    assert "1000" in results
    assert results["500"]["event_count"] == 500
    assert results["1000"]["event_count"] == 1000
    assert results["500"]["total_pipeline_time_seconds"] >= 0.0
