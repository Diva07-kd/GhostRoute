"""
GhostRoute — Latency Profiler
===============================
Measures pipeline processing latency metrics for individual subsystem steps.
"""

from __future__ import annotations

import time
from typing import Callable, Any, Dict


class LatencyProfiler:
    """
    Measures processing delay across pipeline stages.
    """

    @staticmethod
    def profile_stage(stage_name: str, func: Callable[..., Any], *args: Any, **kwargs: Any) -> tuple[Any, float]:
        """Profile a function stage and return result and duration in seconds."""
        t0 = time.perf_counter()
        res = func(*args, **kwargs)
        t1 = time.perf_counter()
        return res, float(t1 - t0)

    def measure_stages(
        self,
        graph_fn: Callable[..., Any],
        incident_fn: Callable[..., Any],
        soar_fn: Callable[..., Any],
        *args: Any
    ) -> Dict[str, float]:

        """Measure individual step processing latencies."""
        # 1. Graph Reconstruction Latency
        t0 = time.perf_counter()
        graph_obj = graph_fn()
        t1 = time.perf_counter()
        graph_ms = (t1 - t0) * 1000.0

        # 2. Incident Generation Latency
        t2 = time.perf_counter()
        incident_obj = incident_fn()
        t3 = time.perf_counter()
        incident_ms = (t3 - t2) * 1000.0

        # 3. SOAR Selection/Planning Latency
        t4 = time.perf_counter()
        soar_obj = soar_fn()
        t5 = time.perf_counter()
        soar_ms = (t5 - t4) * 1000.0

        return {
            "graph_ms": graph_ms,
            "incident_ms": incident_ms,
            "soar_ms": soar_ms
        }
