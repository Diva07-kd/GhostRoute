"""
GhostRoute — Evaluation Benchmark Validator
=============================================
Validates benchmark consistency, repeatability constraints, and metric completeness.
"""

from __future__ import annotations

from typing import List
from evaluation.models import BenchmarkResult


class EvaluationValidator:
    """
    Validates structural completeness and repeatability limits of benchmark results.
    """

    def validate_result(self, result: BenchmarkResult) -> List[str]:
        """Perform validation checks on a completed benchmark run."""
        errors: List[str] = []

        # 1. Metric Completeness check
        p = result.performance
        if p.latency_ms <= 0.0 or p.throughput_eps <= 0.0:
            errors.append(f"Performance summary metrics contain invalid latency or throughput: {p}")

        # 2. Precision & Recall Bounds
        d = result.detections
        for name, val in [("precision", d.precision), ("recall", d.recall), ("f1_score", d.f1_score)]:
            if not (0.0 <= val <= 1.0):
                errors.append(f"Detection accuracy metric '{name}' exceeds standard [0.0, 1.0] range: {val}")

        # 3. Repeatability Check
        if result.events_count <= 0:
            errors.append("Dataset record count is zero or negative.")

        return errors
