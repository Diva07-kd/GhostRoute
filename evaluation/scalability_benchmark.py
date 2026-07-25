"""
GhostRoute — Scalability and Load Benchmark
===========================================
Executes full ingestion, correlation, graph construction, reconstruction, and APRPE
prioritization loops over synthesized high-volume noise workloads.
"""

from __future__ import annotations

import time
import json
from datetime import datetime, UTC
from evaluation.enterprise_noise_generator import EnterpriseNoiseGenerator
from evaluation.latency_profiler import LatencyProfiler
from evaluation.memory_profiler import MemoryProfiler
from evaluation.cpu_profiler import CpuProfiler
from ghostroute.correlation.correlation_engine import CorrelationEngine
from ghostroute.graph.build import build_graph
from ghostroute.reconstruction.reconstruct import reconstruct_attack_paths


def run_scalability_experiment(sizes: list[int]) -> dict[str, Any]:
    generator = EnterpriseNoiseGenerator()
    results = {}

    for size in sizes:
        print(f"Running scalability profile for size: {size} events...")
        # 1. Generate data
        events = generator.generate_noise_stream(size, attack_ratio=0.002)

        # 2. Measure Correlation Engine latency
        engine = CorrelationEngine(max_gap_seconds=300)
        sessions, duration_corr = LatencyProfiler.profile_stage(
            "Correlation Engine",
            engine.correlate,
            events,
        )

        # 3. Measure Graph building latency
        # Convert sessions to required format
        graph, duration_graph = LatencyProfiler.profile_stage(
            "Graph Construction",
            build_graph,
            events,  # build_graph will perform correlation internally
        )

        # 4. Measure Route Reconstruction and APRPE Ranking latency
        paths, duration_recon = LatencyProfiler.profile_stage(
            "Route Reconstruction & Prioritization",
            reconstruct_attack_paths,
            graph,
            max_gap_seconds=300,
            min_hops=2,
        )

        mem_mb = MemoryProfiler.get_process_memory_mb()

        results[str(size)] = {
            "event_count": size,
            "session_count": len(sessions),
            "graph_nodes": graph.number_of_nodes(),
            "graph_edges": graph.number_of_edges(),
            "reconstructed_routes": len(paths),
            "correlation_time_seconds": duration_corr,
            "graph_build_time_seconds": duration_graph,
            "reconstruction_time_seconds": duration_recon,
            "total_pipeline_time_seconds": duration_corr + duration_graph + duration_recon,
            "memory_usage_mb": mem_mb,
        }

    return results


if __name__ == "__main__":
    test_sizes = [1000, 5000, 10000, 25000]
    out = run_scalability_experiment(test_sizes)
    print("\n--- BENCHMARK RESULTS ---")
    print(json.dumps(out, indent=2))
