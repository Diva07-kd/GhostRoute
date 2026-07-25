"""
GhostRoute — Evaluation Statistics Engine
============================================
Aggregates latencies, throughput indicators, and F1 scoring ratios across completed runs.
"""

from __future__ import annotations

from typing import List, Dict, Any
from evaluation.models import BenchmarkResult


class EvaluationStatisticsCompiler:
    """
    Compiles KPIs and statistical ratios over evaluation benchmark logs.
    """

    def compile_statistics(self, results: List[BenchmarkResult]) -> Dict[str, Any]:
        """Aggregate performance and latency metrics over multiple runs."""
        total_runs = len(results)
        total_events = 0
        latency_sum = 0.0
        throughput_sum = 0.0
        f1_sum = 0.0

        for r in results:
            total_events += r.events_count
            latency_sum += r.performance.latency_ms
            throughput_sum += r.performance.throughput_eps
            f1_sum += r.detections.f1_score

        avg_latency = latency_sum / total_runs if total_runs > 0 else 0.0
        avg_throughput = throughput_sum / total_runs if total_runs > 0 else 0.0
        avg_f1 = f1_sum / total_runs if total_runs > 0 else 0.0

        return {
            "evaluation_run_statistics": {
                "total_runs": total_runs,
                "total_events_processed": total_events,
                "average_latency_ms": round(avg_latency, 2),
                "average_throughput_eps": round(avg_throughput, 2),
                "average_f1_score": round(avg_f1, 4)
            }
        }
