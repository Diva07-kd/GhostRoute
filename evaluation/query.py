"""
GhostRoute — Evaluation Query API
====================================
Exposes lookup and analytics search APIs for performance benchmarks and accuracy rates.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Any
from evaluation.models import BenchmarkResult, MetricSummary, DetectionMetrics, GraphMetrics
from evaluation.scalability_profiler import ScalabilityProfiler


class EvaluationQueryService:
    """
    Search and search query API layer for performance runs and research latency matrices.
    """

    def __init__(
        self,
        benchmarks_map: Dict[str, BenchmarkResult],
        scalability_profiler: ScalabilityProfiler
    ) -> None:
        self.benchmarks = benchmarks_map
        self.scalability_profiler = scalability_profiler

    def get_benchmarks(self) -> List[BenchmarkResult]:
        """List all completed benchmark runs."""
        return list(self.benchmarks.values())

    def get_performance(self, benchmark_id: str) -> Optional[MetricSummary]:
        """Lookup latency and throughput summary for a target benchmark run."""
        bench = self.benchmarks.get(benchmark_id)
        return bench.performance if bench else None

    def get_scalability(self, benchmark_id: str) -> Optional[Dict[int, Dict[str, Any]]]:
        """Lookup projected scaling bounds based on a target benchmark run's metrics."""
        bench = self.benchmarks.get(benchmark_id)
        if not bench:
            return None
        return self.scalability_profiler.profile_scalability(
            base_duration_ms=bench.graph.build_time_ms,
            base_memory_mb=bench.performance.memory_mb
        )

    def get_detection_metrics(self, benchmark_id: str) -> Optional[DetectionMetrics]:
        """Lookup quality precision and recall metrics for a target run."""
        bench = self.benchmarks.get(benchmark_id)
        return bench.detections if bench else None

    def get_graph_metrics(self, benchmark_id: str) -> Optional[GraphMetrics]:
        """Lookup attack graph node densities for a target run."""
        bench = self.benchmarks.get(benchmark_id)
        return bench.graph if bench else None
