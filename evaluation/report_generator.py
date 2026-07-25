"""
GhostRoute — Evaluation Report Generator
==========================================
Formats benchmarking results, scalability tables, and comparative charts.
"""

from __future__ import annotations

from typing import Dict, Any, List
from evaluation.models import BenchmarkResult, ComparisonResult


class EvaluationReportGenerator:
    """
    Formats latency profiles and accuracies into scientific layout reports.
    """

    def generate_technical_report(
        self,
        bench_result: BenchmarkResult,
        comparisons: List[ComparisonResult],
        scalability_data: Dict[int, Dict[str, Any]]
    ) -> str:
        """Create a Markdown publication-ready evaluation report."""
        perf = bench_result.performance
        det = bench_result.detections
        g = bench_result.graph
        inc = bench_result.incident
        s = bench_result.soar

        lines = [
            f"# GHOSTROUTE RESEARCH BENCHMARK & EVALUATION REPORT",
            "---",
            f"**Benchmark Run ID:** {bench_result.benchmark_id}",
            f"**Target Dataset:** {bench_result.dataset_name}  |  **Events Count:** {bench_result.events_count}",
            f"**Run Timestamp:** {bench_result.timestamp}",
            "",
            "## 1. Executive Performance Summary",
            f"* **Pipeline Processing Throughput:** {perf.throughput_eps:.2f} EPS (Events Per Second)",
            f"* **Average Event Latency:** {perf.latency_ms:.2f} ms",
            f"* **Peak RAM Footprint:** {perf.memory_mb:.2f} MB",
            f"* **Average CPU Load:** {perf.cpu_percent:.2f}%",
            "",
            "## 2. Detection Accuracy Metrics",
            f"* **Precision:** {det.precision:.4f}  |  **Recall (TPR):** {det.recall:.4f}",
            f"* **F1 Validation Score:** {det.f1_score:.4f}",
            f"* **False Positive Rate (FPR):** {det.fpr:.4f}  |  **False Negative Rate (FNR):** {det.fnr:.4f}",
            f"* **ROC-AUC Score:** {det.roc_auc:.4f}",
            "",
            "## 3. Subsystem Performance Comparison",
            "| Subsystem | Rule Latency (ms) | ML Latency (ms) | Hybrid Latency (ms) | Rule Memory (MB) | ML Memory (MB) |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |"
        ]

        for comp in comparisons:
            lines.append(
                f"| {comp.subsystem} | {comp.rule_engine_perf.latency_ms:.2f} | "
                f"{comp.ml_engine_perf.latency_ms:.2f} | {comp.hybrid_perf.latency_ms:.2f} | "
                f"{comp.rule_engine_perf.memory_mb:.1f} | {comp.ml_engine_perf.memory_mb:.1f} |"
            )

        lines.extend([
            "",
            "## 4. Scalability Projection Curve",
            "| Event Volume | Projected Duration (ms) | Projected Memory (MB) | Node Count | Edge Count |",
            "| :--- | :--- | :--- | :--- | :--- |"
        ])

        for size in sorted(scalability_data.keys()):
            sd = scalability_data[size]
            lines.append(
                f"| {sd['event_count']:,} | {sd['projected_duration_ms']:,} | "
                f"{sd['projected_memory_mb']:.1f} | {sd['projected_node_count']:,} | "
                f"{sd['projected_edge_count']:,} |"
            )

        lines.extend([
            "",
            "## 5. Subsystem Latency Profile Summary",
            f"* **Attack Graph Reconstruction:** {g.build_time_ms:.2f} ms (Node count: {g.node_count})",
            f"* **Incident Builder Creation:** {inc.generation_time_ms:.2f} ms",
            f"* **SOAR Playbook Planning:** {s.planning_time_ms:.2f} ms"
        ])

        return "\n".join(lines)
