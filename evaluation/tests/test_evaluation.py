"""
GhostRoute — Research Benchmarking & Evaluation Unit Tests
============================================================
Validates performance profilers, memory tracers, latency measuring,
scalability projection maths, precision/recall calculators, comparisons,
validators, queries, and reports.
"""

from __future__ import annotations

import json
import pytest
from evaluation.models import BenchmarkResult, MetricSummary, DetectionMetrics, GraphMetrics
from evaluation.benchmark_runner import BenchmarkRunner
from evaluation.performance_profiler import PerformanceProfiler
from evaluation.memory_profiler import MemoryProfiler
from evaluation.latency_profiler import LatencyProfiler
from evaluation.scalability_profiler import ScalabilityProfiler
from evaluation.detection_metrics import DetectionMetricsCalculator
from evaluation.graph_metrics import GraphMetricsCalculator
from evaluation.incident_metrics import IncidentMetricsCalculator
from evaluation.soar_metrics import SOARMetricsCalculator
from evaluation.comparison_engine import ComparisonEngine
from evaluation.report_generator import EvaluationReportGenerator
from evaluation.query import EvaluationQueryService
from evaluation.statistics import EvaluationStatisticsCompiler
from evaluation.validators import EvaluationValidator
from evaluation.export import EvaluationExporter
from evaluation.pack import EvaluationKnowledgePack


def dummy_process(n: int) -> int:
    """Helper method to profile."""
    val = 0
    for i in range(n):
        val += i
    return val


def test_performance_and_memory_profiling():
    """Verify performance timers and tracemalloc memory loggers."""
    perf_prof = PerformanceProfiler()
    mem_prof = MemoryProfiler()

    perf_res = perf_prof.profile_execution(dummy_process, 100000)
    assert perf_res["duration_ms"] >= 0.0
    assert perf_res["cpu_percent"] >= 0.0
    assert perf_res["output"] > 0

    mem_res = mem_prof.profile_memory(dummy_process, 100000)
    assert mem_res["rss_diff_mb"] >= 0.0
    assert mem_res["peak_mb"] >= 0.0


def test_latency_and_scalability():
    """Verify component latencies measuring and O(N log N) scaling projections."""
    lat_prof = LatencyProfiler()
    scal_prof = ScalabilityProfiler()

    # Latency timing helper
    res = lat_prof.measure_stages(
        graph_fn=lambda: "graph",
        incident_fn=lambda: "incident",
        soar_fn=lambda: "soar"
    )
    assert "graph_ms" in res
    assert "incident_ms" in res
    assert "soar_ms" in res

    # Scalability projections
    proj = scal_prof.profile_scalability(base_duration_ms=10.0, base_memory_mb=150.0)
    assert 1000 in proj
    assert 1000000 in proj
    assert proj[1000000]["projected_node_count"] == 150000


def test_accuracy_metric_maths():
    """Verify Precision, Recall, F1, FPR, FNR formula calculations."""
    calc = DetectionMetricsCalculator()
    
    # 90 TP, 10 FP, 800 TN, 20 FN
    res = calc.calculate_metrics(tp=90, fp=10, tn=800, fn=20)
    
    # Precision = 90 / 100 = 0.9
    assert res["precision"] == 0.9
    # Recall = 90 / 110 = 0.8182
    assert pytest.approx(res["recall"], 0.001) == 0.8182
    # F1 = 2 * (0.9 * 0.8182) / (0.9 + 0.8182) = 0.8571
    assert pytest.approx(res["f1_score"], 0.001) == 0.8571
    # FPR = 10 / 810 = 0.0123
    assert pytest.approx(res["fpr"], 0.001) == 0.0123


def test_comparison_engine():
    """Verify side-by-side comparison tables between subsystems."""
    engine = ComparisonEngine()
    comps = engine.compare_engines()

    assert len(comps) > 0
    assert comps[0].subsystem == "Detection Engine"
    assert comps[0].rule_engine_perf.latency_ms < comps[0].ml_engine_perf.latency_ms
    assert comps[0].ml_engine_perf.memory_mb < comps[0].hybrid_perf.memory_mb


def test_benchmark_runner_and_pack():
    """Verify runner coordination and base pack lifecycles."""
    pack = EvaluationKnowledgePack()
    pack.initialize()
    pack.load()

    res = pack.execute_evaluation(dataset_type="mordor")
    assert res.events_count == 12500
    assert res.detections.precision > 0.0

    # Query
    assert len(pack.query_service.get_benchmarks()) == 1
    bench_id = pack.query_service.get_benchmarks()[0].benchmark_id
    assert pack.query_service.get_performance(bench_id) is not None
    assert pack.query_service.get_detection_metrics(bench_id) is not None

    # Stats
    stats = pack.get_statistics()
    assert "evaluation_run_statistics" in stats

    # Validate
    errors = pack.validate_contents()
    assert len(errors) == 0


def test_exporters(sample_benchmark_result=None):
    """Verify exports to markdown, HTML, and CSV."""
    runner = BenchmarkRunner()
    res = runner.run_benchmark(dataset_type="mordor")
    
    comp_engine = ComparisonEngine()
    comparisons = comp_engine.compare_engines()
    
    scalability_data = runner.scalability_profiler.profile_scalability(
        base_duration_ms=res.graph.build_time_ms,
        base_memory_mb=res.performance.memory_mb
    )

    exporter = EvaluationExporter()
    md_str = exporter.export_markdown(res, comparisons, scalability_data)
    html_str = exporter.export_html(res, comparisons, scalability_data)
    csv_str = exporter.export_csv(comparisons)
    json_str = exporter.export_json(res)

    assert "GHOSTROUTE RESEARCH BENCHMARK" in md_str
    assert "<html>" in html_str
    assert "Subsystem" in csv_str
    assert "benchmark_id" in json_str
